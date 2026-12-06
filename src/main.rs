//! Binary entry point. Delegates to [`data_recovery::cli::main_with`], which
//! parses arguments, dispatches, and maps results to a process exit status.

use std::process::ExitCode;

fn main() -> ExitCode {
    let status = data_recovery::cli::main_with(std::env::args_os());
    ExitCode::from(status.code())
}
