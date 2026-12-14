# Password Strength Checker

CLI en Rust para evaluar longitud, variedad de caracteres y patrones predecibles. El análisis habitual funciona sin conexión. La comprobación de filtraciones es opcional y requiere conexión a Internet. La CLI mantiene oculta la contraseña durante la entrada y no la guarda. Cargo descarga las dependencias en la primera compilación. No se garantiza el borrado de copias de la contraseña en memoria.

## Ejecutar

Requisitos de compilación: Rust 1.85 o posterior, Cargo y un compilador de C para la dependencia de TLS.

```bash
cargo run
cargo test
cargo fmt --check
cargo clippy --all-targets
```

Para generar un binario optimizado: `cargo build --release`.

## Interfaz gráfica en Linux

```bash
cargo run -p password-strength-desktop
```

La ventana requiere una sesión gráfica con X11 (o XWayland) y OpenGL. Escribe una contraseña y pulsa Enter o **Analyze**. El campo se oculta al abrir la aplicación y **Show password** alterna la visibilidad. También puedes usar Tab para cambiar de control. El resultado se borra al editar la entrada.

La aplicación de escritorio usa el mismo análisis local que la CLI. Funciona sin conexión y no guarda la contraseña. La consulta opcional de filtraciones sigue disponible desde la CLI.

## Comprobar filtraciones

```bash
cargo run -- --check-breaches
cargo run -- --help
```

La consulta se realiza una vez, después de introducir la contraseña. La aplicación calcula el hash SHA-1 en memoria y envía a Pwned Passwords únicamente sus cinco primeros caracteres hexadecimales por HTTPS. Solicita relleno en la respuesta y compara el sufijo localmente. [Documentación de Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords)

El informe indica si la contraseña aparece en el conjunto consultado, si no hay coincidencias, si la consulta falló o si se omitió. Una coincidencia muestra una advertencia y recomienda cambiar la contraseña donde se utilice. La puntuación local se presenta también cuando la consulta falla o agota su tiempo de espera de cinco segundos. Una búsqueda sin coincidencias solo informa sobre el conjunto consultado.

## Arquitectura

- `lib.rs`: expone el evaluador local que comparten la CLI y la ventana.
- `desktop/src/main.rs`: ventana de escritorio y estado del formulario.
- `main.rs`: opciones de la CLI, entrada oculta y coordinación del informe.
- `breaches.rs`: consulta opcional y comparación local con las respuestas de Pwned Passwords.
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

La puntuación es una regla de este proyecto, no una estimación de entropía, tiempo de crackeo ni certificación de seguridad. La variedad de caracteres no es un requisito obligatorio. El resultado de la comprobación de filtraciones se muestra por separado. Se recomienda usar contraseñas únicas generadas aleatoriamente y MFA.

## Pruebas

Los tests unitarios comprueban los límites de longitud, las categorías de complejidad, los ocho detectores y las puntuaciones de la evaluación completa. La comprobación de filtraciones se prueba con respuestas simuladas y contraseñas ficticias, sin acceso a la red. `Cargo.lock` fija las versiones de las dependencias.
