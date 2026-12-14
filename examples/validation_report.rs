//! Prints the validation report in Markdown, comparing this estimator with
//! zxcvbn on `tests/validation/passwords.tsv`.
//!
//! ```bash
//! cargo run --example validation_report > docs/validation.md
//! ```

#[path = "../tests/validation/set.rs"]
mod set;

const CATEGORIES: [&str; 6] = [
    "leaked",
    "predictable",
    "passphrase",
    "random_short",
    "random",
    "known_gap",
];

fn main() {
    let rows = set::rows();
    let checked: Vec<_> = rows
        .iter()
        .filter(|row| row.entry.category != "known_gap")
        .collect();
    let ours: Vec<f64> = checked.iter().map(|row| row.bits).collect();
    let theirs: Vec<f64> = checked.iter().map(|row| row.zxcvbn_bits).collect();

    println!("# Validación del estimador");
    println!();
    println!(
        "Generado con `cargo run --example validation_report > docs/validation.md` a partir de \
         [`tests/validation/passwords.tsv`](../tests/validation/passwords.tsv). La prueba \
         [`tests/validation.rs`](../tests/validation.rs) comprueba las mismas condiciones en cada \
         ejecución de `cargo test`."
    );
    println!();
    println!("## Resumen");
    println!();
    println!("| Categoría | Esperado | Contraseñas | Cumplen |");
    println!("|---|---|---:|---:|");
    for category in CATEGORIES {
        let in_category: Vec<_> = rows
            .iter()
            .filter(|row| row.entry.category == category)
            .collect();
        let met = in_category
            .iter()
            .filter(|row| set::meets_expectation(category, &row.status) == Some(true))
            .count();
        let expected = match category {
            "leaked" => "Very Weak",
            "predictable" => "Very Weak o Weak",
            "passphrase" => "Fair o Strong",
            "random_short" => "Very Weak o Fair",
            "random" => "Very Strong",
            _ => "Sin expectativa",
        };
        let met = if category == "known_gap" {
            "—".to_owned()
        } else {
            met.to_string()
        };
        println!(
            "| `{category}` | {expected} | {} | {met} |",
            in_category.len()
        );
    }
    println!();
    println!(
        "Correlación de Spearman entre los bits ajustados y los de zxcvbn, sin `known_gap`: **{:.3}** \
         ({} contraseñas).",
        set::spearman(&ours, &theirs),
        checked.len()
    );
    println!();
    println!(
        "zxcvbn cuenta cada carácter suelto como 10 opciones; este motor usa el alfabeto inferido de la \
         contraseña. Por eso las contraseñas aleatorias tienen más bits aquí, y la comparación usa el \
         orden de las contraseñas y no sus valores. Las diferencias más grandes en el otro sentido se \
         deben a los diccionarios en español, que zxcvbn no tiene."
    );
    println!();
    println!("## Resultados");
    println!();
    println!("| Categoría | Contraseña | Puntuación | Estado | Bits | zxcvbn (0–4) | Bits zxcvbn | Nota |");
    println!("|---|---|---:|---|---:|---:|---:|---|");
    for row in &rows {
        let mark = match set::meets_expectation(row.entry.category, &row.status) {
            Some(false) => " ⚠",
            _ => "",
        };
        println!(
            "| `{}` | `{}` | {} | {}{mark} | {:.1} | {} | {:.1} | {} |",
            row.entry.category,
            row.entry.password.replace('|', "\\|"),
            row.score,
            row.status,
            row.bits,
            row.zxcvbn_score,
            row.zxcvbn_bits,
            row.entry.note
        );
    }
}
