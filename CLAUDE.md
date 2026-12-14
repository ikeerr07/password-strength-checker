# Password Strength Checker

## Contexto

Herramienta en Rust para evaluar y generar contraseñas. El análisis local es compartido por la CLI, la aplicación de escritorio para Linux, Windows y macOS y la API para Rust y WebAssembly. El análisis habitual funciona sin conexión. La consulta de filtraciones es opcional y usa Pwned Passwords.

El workspace usa Rust 1.85 como versión mínima y conserva `Cargo.lock`. Desde la raíz, `cargo run` abre la ventana. Selecciona de forma explícita el paquete `password-strength-checker` para usar la CLI. Los textos de la aplicación están principalmente en inglés y el [README](README.md) está en español.

## Mapa del código

| Ruta | Responsabilidad |
|---|---|
| [`src/lib.rs`](src/lib.rs) y [`src/password_check.rs`](src/password_check.rs) | API compartida. `evaluate(&str)` y `evaluate_with_personal_info` devuelven un `PasswordAnalysis` con resultados derivados. |
| [`src/patterns.rs`](src/patterns.rs) y [`src/patterns_helper.rs`](src/patterns_helper.rs) | Detectores con el coste en intentos de cada coincidencia y recomendaciones. Solo se informa de los patrones que usa la descomposición más barata y de las posiciones que cubren. |
| [`src/dictionaries.rs`](src/dictionaries.rs), [`data/`](data/) y [`scripts/build_dictionaries.py`](scripts/build_dictionaries.py) | Diccionarios ordenados por frecuencia (contraseñas filtradas, palabras inglesas, nombres y apellidos) tras la opción `dictionaries`. `Common` y `Leetspeak` solo usan las contraseñas filtradas, que son las que activan `allow_common_passwords`; palabras y nombres tienen sus propios tipos. Las listas se regeneran con el script y sus licencias están en [`data/SOURCES.md`](data/SOURCES.md). No añadas fuentes CC BY-SA. |
| [`src/length.rs`](src/length.rs), [`src/complexity.rs`](src/complexity.rs), [`src/entropy.rs`](src/entropy.rs) y [`src/scoring.rs`](src/scoring.rs) | Métricas locales y puntuación de 0 a 100: un punto por bit de entropía ajustada, con topes por longitud. |
| [`src/guesses.rs`](src/guesses.rs) | Modelo de intentos al estilo zxcvbn. Cada detector informa del coste de sus coincidencias y se elige la descomposición más barata. La cobertura de caracteres se informa aparte y ya no interviene en la puntuación. |
| [`src/personal_info.rs`](src/personal_info.rs) y [`src/policies.rs`](src/policies.rs) | Comprobación local de datos personales aportados voluntariamente y evaluación de políticas TOML. La política tiene un resultado independiente de la puntuación. |
| [`src/main.rs`](src/main.rs), [`src/audit.rs`](src/audit.rs) y [`src/report.rs`](src/report.rs) | CLI interactiva, modo no interactivo para CI/CD y presentación en terminal. |
| [`src/breaches.rs`](src/breaches.rs) y [`src/generator.rs`](src/generator.rs) | Consulta de filtraciones por prefijo y generación con aleatoriedad del sistema operativo. Ambos se reutilizan desde la ventana. |
| [`src/breach_status.rs`](src/breach_status.rs) | `BreachStatus` (`skipped`, `found`, `no_match`, `unavailable`): resultado de la consulta de filtraciones que recogen los informes y exportaciones. Se compila sin `breach-check`. |
| [`src/export.rs`](src/export.rs) y [`src/reporting/`](src/reporting/) | Modelo de informe y exportadores JSON, CSV, HTML, PDF y Markdown. La escritura a archivo conserva los destinos existentes. |
| [`desktop/src/`](desktop/src/) | Interfaz egui/eframe con pestañas de análisis y generación, consulta de filtraciones en segundo plano y diálogos de archivos. |
| [`src/wasm.rs`](src/wasm.rs) | Bindings de WebAssembly. `evaluatePassword` usa el mismo motor local. |

Las capacidades opcionales están en [`Cargo.toml`](Cargo.toml). La opción `cli` agrupa `reports`, `generate`, `breach-check` y la entrada de terminal. El escritorio selecciona las capacidades que necesita. La compilación WebAssembly activa `wasm` y `dictionaries` con las opciones por defecto desactivadas.

## Manejo de contraseñas

- Usa `SecretBox<String>` para datos sensibles que posee la aplicación y `Zeroizing<T>` para las representaciones temporales. Acota los préstamos de texto claro y evita duplicarlos para pasarlos entre módulos.
- El editor oculto de escritorio usa [`MaskedInput`](desktop/src/masked_input.rs) para que egui manipule la máscara. Tras el análisis local, la ventana vacía la contraseña y los campos personales y conserva el informe.
- `BreachQuery` prepara el prefijo y el sufijo protegidos antes de descartar la contraseña. Envía por HTTPS solo los cinco primeros caracteres hexadecimales del hash SHA-1 y compara el sufijo localmente. La petición se activa de forma explícita.
- Los informes, registros y resultados estructurados excluyen la contraseña, el hash, sus fragmentos y los datos personales aportados. Conserva la lista de campos permitidos de `AuditReport` al ampliar las exportaciones.
- La limpieza se limita a los buffers que controla la aplicación. La terminal, los eventos de la interfaz, el portapapeles, JavaScript y el sistema operativo pueden manejar sus propias copias. Consulta [Protección en memoria](README.md#protección-en-memoria).

## Comandos de trabajo

```bash
cargo run
cargo run -p password-strength-checker -- --help
cargo run -p password-strength-checker -- generate --length 32 --no-symbols
cargo fmt --all --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p password-strength-checker --no-default-features --lib
cargo build --locked -p password-strength-checker --lib --no-default-features --features wasm,dictionaries --release --target wasm32-unknown-unknown
```

`audit --policy PATH` lee una línea UTF-8 desde stdin, entrega JSON por defecto y envía los diagnósticos a stderr. Los códigos de salida son `0` para política superada, `1` para política incumplida, `2` para contraseña encontrada en filtraciones y `3` para error o comprobación requerida incompleta. Si coinciden estados, la prioridad es `3 → 2 → 1 → 0`.

[`tests/validation.rs`](tests/validation.rs) contrasta el motor con un conjunto clasificado de contraseñas y con zxcvbn, que es solo una dependencia de desarrollo. Si un cambio altera las puntuaciones, regenera [`docs/validation.md`](docs/validation.md) con `cargo run -p password-strength-checker --example validation_report > docs/validation.md`. No ajustes las categorías del conjunto para que pase una prueba: si el resultado cambia, revisa el motor o documenta la limitación como `known_gap`.

El workflow [`audit.yml`](.github/workflows/audit.yml) ejecuta las pruebas del workspace en Linux, Windows y macOS, verifica los códigos de salida con contraseñas ficticias y compila el motor WebAssembly. Mantén el código portable: nada de rutas, permisos o llamadas específicas de un sistema sin su equivalente en los otros. En Windows, `aws-lc-rs` usa objetos NASM precompilados para no requerir NASM. Para probar filtraciones, usa respuestas simuladas como las de `src/breaches.rs`. El [README](README.md) contiene los ejemplos de configuración, exportación e integración.
