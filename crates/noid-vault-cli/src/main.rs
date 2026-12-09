use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match noid_vault_cli::cli::run_cli(&args) {
        Ok(val) => {
            match serde_json::to_string_pretty(&val) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("internal json serialization error: {e}");
                    return ExitCode::from(1);
                }
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
    }
}
