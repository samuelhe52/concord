//! A profile script: `main(config)` over a whole profile as JSON, with `console` and nothing
//! else of the host.

use std::cell::Cell;
use std::time::{Duration, Instant};

use rquickjs::convert::List;
use rquickjs::{CatchResultExt, CaughtError, Context, Function, Promise, Runtime, Value};

use crate::script::ScriptError;

const ENTRY: &str = "main";

const MEMORY_PER_INPUT_BYTE: usize = 16;
const MEMORY_FLOOR: usize = 256 << 20;
const OUTPUT_PER_INPUT_BYTE: usize = 2;
const OUTPUT_FLOOR: usize = 64 << 20;
const INPUT_BYTES_PER_SECOND: usize = 2 << 20;
const TIME_FLOOR: Duration = Duration::from_secs(10);
const MAX_CONSOLE_LINES: usize = 256;

const PRELUDE: &str = r#"(() => {
  const log = globalThis.__log;
  delete globalThis.__log;
  const text = (values) => values.map((value) => {
    if (typeof value === "string") return value;
    try { return JSON.stringify(value) ?? String(value); } catch { return String(value); }
  }).join(" ");
  globalThis.console = Object.fromEntries(
    ["log", "info", "warn", "error", "debug", "trace"].map((level) => [level, (...values) => log(level, text(values))]),
  );
  const { getOwnPropertyDescriptor: own, hasOwn } = Object;
  const stackOf = Function.prototype.call.bind(own(Error.prototype, "stack").get);
  return (error, limit) => {
    if (typeof error === "string") return error.length <= limit ? [error, null] : null;
    const field = own(error, "message");
    if (!field || !hasOwn(field, "value") || typeof field.value !== "string") return;
    const message = field.value;
    if (message.length > limit) return;
    const stack = stackOf(error);
    const fits = typeof stack === "string" && message.length + stack.length < limit;
    return [message, fits ? stack : null];
  };
})();"#;

/// What one run may take: the script blocks the config it makes, so a run that never ends
/// would leave the host without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Budget {
    memory: usize,
    output: usize,
    time: Duration,
}

impl Budget {
    fn for_input(bytes: usize) -> Budget {
        let seconds = u64::try_from(bytes / INPUT_BYTES_PER_SECOND).unwrap_or(u64::MAX);
        Budget {
            memory: bytes
                .saturating_mul(MEMORY_PER_INPUT_BYTE)
                .max(MEMORY_FLOOR),
            output: bytes
                .saturating_mul(OUTPUT_PER_INPUT_BYTE)
                .max(OUTPUT_FLOOR),
            time: Duration::from_secs(seconds).max(TIME_FLOOR),
        }
    }
}

/// Runs `main(config)` of `script` over `config`, a JSON object. `None`: `main` returned
/// `undefined` or `null`, which keeps the config as given, whatever it did to its argument.
pub fn run_profile_script(
    name: &str,
    script: &[u8],
    config: &str,
) -> Result<Option<String>, ScriptError> {
    run(name, script, config, Budget::for_input(config.len()))
}

fn run(
    name: &str,
    script: &[u8],
    config: &str,
    budget: Budget,
) -> Result<Option<String>, ScriptError> {
    let fail = |err: rquickjs::Error| ScriptError(err.to_string());
    let runtime = Runtime::new().map_err(fail)?;
    runtime.set_memory_limit(budget.memory);
    let deadline = Instant::now() + budget.time;
    runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
    let context = Context::full(&runtime).map_err(fail)?;
    context
        .with(|ctx| {
            let explain = |error: CaughtError<'_>| describe(error, budget.memory);
            let job_details = install(&ctx, name).catch(&ctx).map_err(explain)?;
            ctx.eval::<Value<'_>, _>(script)
                .catch(&ctx)
                .map_err(explain)?;
            // A top-level `const main` is a lexical binding, not a property of the global object.
            let entry: Function<'_> = ctx
                .eval(ENTRY.as_bytes())
                .map_err(|_| format!("script does not define {ENTRY}()"))?;
            let parsed: Value<'_> = ctx.json_parse(config).catch(&ctx).map_err(|error| {
                out_of_memory(&error, budget.memory)
                    .unwrap_or_else(|| "profile is not valid JSON".to_string())
            })?;
            let result: Value<'_> = entry.call((parsed,)).catch(&ctx).map_err(explain)?;
            let result = match result.as_promise() {
                Some(promise) => settle(promise, &job_details, budget.memory, deadline)
                    .map_err(|error| error.0)?,
                None => result,
            };
            if result.is_undefined() || result.is_null() {
                return Ok(None);
            }
            let json = ctx
                .json_stringify(result)
                .catch(&ctx)
                .map_err(explain)?
                .ok_or_else(|| format!("{ENTRY}() returned a value that is not JSON"))?;
            let text = json
                .to_string()
                .map_err(|error| match error {
                    rquickjs::Error::Unknown => rquickjs::Error::Exception,
                    other => other,
                })
                .catch(&ctx)
                .map_err(explain)?;
            if text.len() > budget.output {
                return Err(format!(
                    "{ENTRY}() output exceeds {} MiB",
                    budget.output >> 20
                ));
            }
            Ok(Some(text))
        })
        .map_err(ScriptError)
}

/// A job that throws fails the run only when `promise` never settles.
fn settle<'js>(
    promise: &Promise<'js>,
    job_details: &Function<'js>,
    memory: usize,
    deadline: Instant,
) -> Result<Value<'js>, ScriptError> {
    let ctx = promise.ctx();
    let explain = |error| ScriptError(describe(error, memory));
    let mut failed = None;
    loop {
        if let Some(result) = promise.result() {
            return result.catch(ctx).map_err(explain);
        }
        if Instant::now() >= deadline {
            return Err(ScriptError("interrupted".to_string()));
        }
        match super::bytecode::execute_job(ctx).catch(ctx) {
            Ok(false) => {
                return Err(failed.unwrap_or_else(|| {
                    ScriptError(format!("{ENTRY}() returned a Promise that did not settle"))
                }));
            }
            Err(error) if promise.state() == rquickjs::promise::PromiseState::Pending => {
                failed.get_or_insert_with(|| describe_job(error, job_details, memory));
            }
            _ => {}
        }
    }
}

fn describe_job<'js>(
    error: CaughtError<'js>,
    details: &Function<'js>,
    memory: usize,
) -> ScriptError {
    let thrown = match error {
        CaughtError::Exception(exception) => exception.into_value(),
        CaughtError::Value(value) if value.is_string() => value,
        other => return ScriptError(describe(other, memory)),
    };
    let internal = thrown.is_uncatchable_error();
    let Ok(List((message, stack))) = details
        .call::<_, List<(String, Option<String>)>>((thrown, super::run::MAX_LOG_LINE))
        .catch(details.ctx())
    else {
        return ScriptError("a job failed".to_string());
    };
    if internal && message == "out of memory" {
        return ScriptError(memory_message(memory));
    }
    ScriptError(with_stack(message, stack))
}

fn install<'js>(ctx: &rquickjs::Ctx<'js>, name: &str) -> rquickjs::Result<Function<'js>> {
    let name = name.to_string();
    let lines = Cell::new(0usize);
    let log = move |level: String, text: rquickjs::CString<'_>| {
        if lines.replace(lines.get() + 1) >= MAX_CONSOLE_LINES {
            return;
        }
        let line = super::run::console_line(text.as_bytes());
        match level.as_str() {
            "debug" => tracing::debug!("[profile script] {name}: {line}"),
            "warn" => tracing::warn!("[profile script] {name}: {line}"),
            "error" => tracing::error!("[profile script] {name}: {line}"),
            _ => tracing::info!("[profile script] {name}: {line}"),
        }
    };
    ctx.globals()
        .set("__log", Function::new(ctx.clone(), log)?)?;
    ctx.eval(PRELUDE)
}

fn memory_message(limit: usize) -> String {
    format!("script ran out of memory (limit {} MiB)", limit >> 20)
}

fn out_of_memory(error: &CaughtError<'_>, limit: usize) -> Option<String> {
    let message = memory_message(limit);
    match error {
        CaughtError::Exception(exception)
            if exception
                .get::<_, String>("name")
                .is_ok_and(|name| name == "InternalError")
                && exception.message().as_deref() == Some("out of memory") =>
        {
            Some(message)
        }
        // QuickJS throws null when it cannot even allocate the error.
        CaughtError::Value(value) if value.is_null() => Some(message + ", or threw null"),
        _ => None,
    }
}

fn describe(error: CaughtError<'_>, memory: usize) -> String {
    if let Some(message) = out_of_memory(&error, memory) {
        return message;
    }
    match error {
        CaughtError::Exception(exception) => {
            let message = exception.message().unwrap_or_else(|| exception.to_string());
            with_stack(message, exception.stack())
        }
        other => other.to_string(),
    }
}

fn with_stack(message: String, stack: Option<String>) -> String {
    match stack {
        Some(stack) if !stack.trim().is_empty() => format!("{message}\n{}", stack.trim()),
        _ => message,
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
