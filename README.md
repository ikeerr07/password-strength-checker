# Password Strength Checker

CLI local en Rust para evaluar longitud, variedad de caracteres y patrones predecibles. No requiere red para analizar contraseñas y no imprime ni guarda la contraseña. Cargo necesita obtener `rpassword` para compilar por primera vez. No se garantiza el borrado de copias de la contraseña en memoria; no usar como sustituto de un gestor de contraseñas.

## Ejecutar

Requisitos: Rust estable moderno (1.70 o posterior; la dependencia puede requerir una versión superior) y Cargo.

```bash
cargo run
cargo test
cargo fmt --check
cargo clippy --all-targets
```

Para generar un binario optimizado: `cargo build --release`.

### Interfaz gráfica (Linux)

Requiere un entorno de escritorio con X11 o Wayland y soporte OpenGL.

```bash
cargo run --features gui --bin gui
```

La ventana oculta la contraseña al abrirse; el botón «Mostrar» la muestra u oculta. Se analiza con el botón «Analizar» o con Enter, y el flujo se puede completar con teclado. Cualquier cambio en el campo borra el resultado anterior. Usa el mismo análisis que la CLI.

## Arquitectura

- `lib.rs`: módulos compartidos por la CLI y la interfaz gráfica.
- `main.rs`: entrada oculta, gestión de errores y presentación del resultado.
- `bin/gui.rs`: ventana de escritorio (feature `gui`, con `eframe`).
- `password_check.rs`: `evaluate(&str)` devuelve el análisis completo como datos.
- `length.rs`: longitud por valores escalares Unicode; 0–7, 8–14, 15–19, 20+.
- `complexity.rs`: cuatro categorías, puntuación de 0 a 4; letras y números Unicode, puntuación ASCII.
- `patterns.rs`: catálogo de detectores con sus etiquetas, penalizaciones y recomendaciones.
- `patterns_helper.rs`: ocho detectores, sus pruebas y las representaciones compartidas de la contraseña.
- `scoring.rs`: puntuación heurística y recomendaciones.
- `report.rs`: informe de terminal sin contraseña ni fragmentos de esta.

## Criterios de detección

| Detector | Regla |
|---|---|
| Numeric | 4+ dígitos ASCII consecutivos, ascendentes o descendentes, sin salto de 9 a 0 |
| Alphabetic | 4+ letras ASCII consecutivas, ignorando mayúsculas |
| RepeatedChar | 4+ caracteres iguales consecutivos |
| KeyboardPatterns | 4+ caracteres de rutas de teclado predefinidas, en ambos sentidos |
| Common | Coincidencia parcial con un pequeño diccionario integrado |
| Dates | Posibles años 1900–2099 o fechas válidas YYYYMMDD/DDMMYYYY con o sin separadores - / . |
| RepeatedPatt | Dos copias adyacentes de un bloque de 2–8 caracteres no todos iguales |
| Leetspeak | Palabras del diccionario tras sustituciones predefinidas |

Estas reglas son heurísticas: un año aparente puede formar parte de un número aleatorio; una palabra común puede aparecer en una frase larga segura. Los detectores pueden solaparse y se cuentan por categoría, no por número de ocurrencias. El teclado y el diccionario no son exhaustivos. El mapeo leetspeak no contempla todas las sustituciones posibles.

## Score

Longitud: 4 puntos por carácter hasta 80. Variedad: 5 puntos por categoría hasta 20. Se descuentan 10–30 puntos por cada tipo de patrón. Se aplican límites conservadores para contraseñas cortas, palabras comunes, leetspeak y otros patrones. Los rangos 0–19, 20–39, 40–59, 60–79 y 80–100 corresponden a VeryWeak, Weak, Moderate, Strong y VeryStrong.

La puntuación es una regla de este proyecto, no una estimación de entropía, tiempo de crackeo ni certificación de seguridad. La variedad de caracteres no es un requisito obligatorio. No hay consulta de bases de contraseñas filtradas. Se recomienda usar contraseñas únicas generadas aleatoriamente y MFA.

## Pruebas

Los tests unitarios comprueban los límites de longitud, las categorías de complejidad, los ocho detectores y las puntuaciones de la evaluación completa. Usa contraseñas ficticias para las pruebas. `Cargo.lock` fija las versiones de las dependencias.
