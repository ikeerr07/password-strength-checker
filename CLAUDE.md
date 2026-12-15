# Password Strength Checker

## Contexto

Herramienta en Rust para evaluar y generar contraseñas. El análisis local es compartido por la CLI, la aplicación de escritorio para Linux, Windows y macOS y la API para Rust y WebAssembly. El análisis habitual funciona sin conexión. La consulta de filtraciones es opcional y usa Pwned Passwords.

El workspace usa Rust 1.85 como versión mínima y conserva `Cargo.lock`. Desde la raíz, `cargo run` abre la ventana. Selecciona de forma explícita el paquete `password-strength-checker` para usar la CLI. Los textos de la aplicación están principalmente en inglés y el [README](README.md) está en español.

El modelo es *open core*. Todo el repositorio está bajo Apache-2.0 ([`LICENSE`](LICENSE), atribuciones en [`NOTICE`](NOTICE)) salvo [`enterprise/`](enterprise/), que tiene licencia comercial ([`enterprise/LICENSE`](enterprise/LICENSE), borrador pendiente de revisión legal). Las políticas, el modo `audit` y la exportación de informes pertenecen a `enterprise/`. El núcleo no puede depender de `enterprise/`, y el código con licencia comercial no se copia fuera de esa carpeta.

## Mapa del código

| Ruta | Responsabilidad |
|---|---|
| [`src/lib.rs`](src/lib.rs) y [`src/password_check.rs`](src/password_check.rs) | API compartida. `evaluate(&str)` y `evaluate_with_personal_info` devuelven un `PasswordAnalysis` con resultados derivados. |
| [`src/patterns.rs`](src/patterns.rs) y [`src/patterns_helper.rs`](src/patterns_helper.rs) | Detectores con el coste en intentos de cada coincidencia y recomendaciones. Solo se informa de los patrones que usa la descomposición más barata y de las posiciones que cubren. |
| [`src/dictionaries.rs`](src/dictionaries.rs), [`data/`](data/) y [`scripts/build_dictionaries.py`](scripts/build_dictionaries.py) | Diccionarios ordenados por frecuencia (contraseñas filtradas, palabras inglesas, nombres y apellidos) tras la opción `dictionaries`. `Common` y `Leetspeak` solo usan las contraseñas filtradas, que son las que activan `allow_common_passwords`; palabras y nombres tienen sus propios tipos. Las listas se regeneran con el script y sus licencias están en [`data/SOURCES.md`](data/SOURCES.md). No añadas fuentes CC BY-SA. |
| [`src/length.rs`](src/length.rs), [`src/complexity.rs`](src/complexity.rs), [`src/entropy.rs`](src/entropy.rs) y [`src/scoring.rs`](src/scoring.rs) | Métricas locales y puntuación de 0 a 100: un punto por bit de entropía ajustada, con topes por longitud. |
| [`src/guesses.rs`](src/guesses.rs) | Modelo de intentos al estilo zxcvbn. Cada detector informa del coste de sus coincidencias y se elige la descomposición más barata. La cobertura de caracteres se informa aparte y ya no interviene en la puntuación. |
| [`src/personal_info.rs`](src/personal_info.rs) | Comprobación local de datos personales aportados voluntariamente. |
| [`src/main.rs`](src/main.rs) y [`src/cli.rs`](src/cli.rs) | CLI Community. `cli` contiene la entrada oculta, el informe de terminal y el generador que comparten las dos CLI. |
| [`src/breaches.rs`](src/breaches.rs) y [`src/generator.rs`](src/generator.rs) | Consulta de filtraciones por prefijo y generación con aleatoriedad del sistema operativo. Ambos se reutilizan desde la ventana. |
| [`src/notices.rs`](src/notices.rs) y [`desktop/src/about.rs`](desktop/src/about.rs) | Textos de `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES` y [`PRIVACY.md`](PRIVACY.md) incluidos en los binarios. Los muestran `--licenses`, `--privacy` y la pestaña **About**. |
| [`src/breach_status.rs`](src/breach_status.rs) | `BreachStatus` (`skipped`, `found`, `no_match`, `unavailable`): resultado de la consulta de filtraciones que recogen los informes y exportaciones. Se compila sin `breach-check`. |
| [`desktop/src/`](desktop/src/) | Interfaz egui/eframe con pestañas de análisis, generación y **About**, y consulta de filtraciones en segundo plano. [`theme.rs`](desktop/src/theme.rs) define colores, fuentes y estilos de los temas claro y oscuro; [`result_view.rs`](desktop/src/result_view.rs), el resultado con el mapa de intentos (`PatternResult::segments`: solo longitudes y categorías). La opción `enterprise` añade el panel de `enterprise/src/desktop/`. |
| [`enterprise/src/policies.rs`](enterprise/src/policies.rs) | Paquete `password-strength-enterprise`, licencia comercial. Políticas TOML; la política tiene un resultado independiente de la puntuación. |
| [`enterprise/src/export.rs`](enterprise/src/export.rs) y [`enterprise/src/reporting/`](enterprise/src/reporting/) | Modelo de informe y exportadores JSON, CSV, HTML, PDF y Markdown. La escritura a archivo conserva los destinos existentes. |
| [`enterprise/src/main.rs`](enterprise/src/main.rs), [`enterprise/src/audit.rs`](enterprise/src/audit.rs) y [`enterprise/src/desktop/`](enterprise/src/desktop/) | CLI Enterprise, modo no interactivo para CI/CD y controles de política y exportación de la ventana (opción `desktop`). |
| [`src/wasm.rs`](src/wasm.rs) | Bindings de WebAssembly. `evaluatePassword` usa el mismo motor local. |

Las capacidades opcionales están en [`Cargo.toml`](Cargo.toml). La opción `cli` agrupa `generate`, `breach-check`, `dictionaries` y la entrada de terminal. El escritorio selecciona las capacidades que necesita. La compilación WebAssembly activa `wasm` y `dictionaries` con las opciones por defecto desactivadas.

## Manejo de contraseñas

- Usa `SecretBox<String>` para datos sensibles que posee la aplicación y `Zeroizing<T>` para las representaciones temporales. Acota los préstamos de texto claro y evita duplicarlos para pasarlos entre módulos.
- El editor oculto de escritorio usa [`MaskedInput`](desktop/src/masked_input.rs) para que egui manipule la máscara. Tras el análisis local, la ventana vacía la contraseña y los campos personales y conserva el informe.
- `BreachQuery` prepara el prefijo y el sufijo protegidos antes de descartar la contraseña. Envía por HTTPS solo los cinco primeros caracteres hexadecimales del hash SHA-1 y compara el sufijo localmente. La petición se activa de forma explícita.
- Los informes, registros y resultados estructurados excluyen la contraseña, el hash, sus fragmentos y los datos personales aportados. Conserva la lista de campos permitidos de `AuditReport` al ampliar las exportaciones.
- [`PRIVACY.md`](PRIVACY.md) describe qué se envía, a quién y cuándo (borrador pendiente de revisión legal). Antes de añadir una conexión de red, telemetría, un archivo que la aplicación guarde por su cuenta o un cambio en la petición a Pwned Passwords, actualiza la política en los dos idiomas; una prueba de `src/breaches.rs` comprueba que coincide con el host, el `User-Agent` y el relleno.
- La limpieza se limita a los buffers que controla la aplicación. La terminal, los eventos de la interfaz, el portapapeles, JavaScript y el sistema operativo pueden manejar sus propias copias. Consulta [Protección en memoria](README.md#protección-en-memoria).

## Comandos de trabajo

```bash
cargo run
cargo run -p password-strength-checker -- --help
cargo run -p password-strength-checker -- generate --length 32 --no-symbols
cargo run -p password-strength-desktop --features enterprise
cargo fmt --all --check
cargo test --locked --workspace
cargo test --locked -p password-strength-desktop -p password-strength-enterprise --all-features
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p password-strength-desktop -p password-strength-enterprise --all-targets --all-features -- -D warnings
cargo test --locked -p password-strength-checker --no-default-features --lib
cargo build --locked -p password-strength-checker --lib --no-default-features --features wasm,dictionaries --release --target wasm32-unknown-unknown
```

`password-strength-enterprise audit --policy PATH` lee una línea UTF-8 desde stdin, entrega JSON por defecto y envía los diagnósticos a stderr. Los códigos de salida son `0` para política superada, `1` para política incumplida, `2` para contraseña encontrada en filtraciones y `3` para error o comprobación requerida incompleta. Si coinciden estados, la prioridad es `3 → 2 → 1 → 0`.

[`tests/validation.rs`](tests/validation.rs) contrasta el motor con un conjunto clasificado de contraseñas y con zxcvbn, que es solo una dependencia de desarrollo. Si un cambio altera las puntuaciones, regenera [`docs/validation.md`](docs/validation.md) con `cargo run -p password-strength-checker --example validation_report > docs/validation.md`. No ajustes las categorías del conjunto para que pase una prueba: si el resultado cambia, revisa el motor o documenta la limitación como `known_gap`.

[`deny.toml`](deny.toml) solo acepta licencias permisivas. Si cambian las dependencias, ejecuta `cargo deny --workspace check` y regenera `THIRD-PARTY-NOTICES` con `cargo about generate --locked --fail --workspace --all-features about.hbs -o THIRD-PARTY-NOTICES`. No edites ese archivo a mano ni añadas excepciones a `deny.toml` sin explicar el motivo.

Las versiones siguen el versionado semántico y se publican al subir una etiqueta `vX.Y.Z` con [`release.yml`](.github/workflows/release.yml). La etiqueta, la `version` de los tres `Cargo.toml` y una sección `## [X.Y.Z]` de [`CHANGELOG.md`](CHANGELOG.md) deben coincidir; [`scripts/release-notes.sh`](scripts/release-notes.sh) lo comprueba. Anota en `CHANGELOG.md` los cambios visibles para el usuario. Los binarios aún no están firmados.

El workflow [`audit.yml`](.github/workflows/audit.yml) ejecuta las pruebas del workspace en Linux, Windows y macOS, verifica los códigos de salida con contraseñas ficticias y compila el motor WebAssembly. Mantén el código portable: nada de rutas, permisos o llamadas específicas de un sistema sin su equivalente en los otros. En Windows, `aws-lc-rs` usa objetos NASM precompilados para no requerir NASM. Para probar filtraciones, usa respuestas simuladas como las de `src/breaches.rs`. El [README](README.md) contiene los ejemplos de configuración, exportación e integración.
