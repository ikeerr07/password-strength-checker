use rpassword::read_password;
use std::io::{self, Write};
use std::process::ExitCode;

mod complexity;
mod length;
mod password_check;
mod patterns;
mod patterns_helper;
mod report;
mod scoring;

use password_check::password_check;

fn main() -> ExitCode {
    println!("========== PASSWORD STRENGTH CHECKER ==========");
    print!("Ingresa la contraseña: ");
    if io::stdout().flush().is_err() {
        eprintln!("Error al escribir en la terminal.");
        return ExitCode::FAILURE;
    }
    match read_password() {
        Ok(password) => {
            password_check(password);
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("Error al leer la contraseña de forma oculta.");
            ExitCode::FAILURE
        }
    }
}
