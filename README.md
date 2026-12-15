# Password Strength Checker

Herramienta en Rust para evaluar longitud, variedad de caracteres y patrones predecibles. El análisis habitual funciona sin conexión. La comprobación de filtraciones es opcional y requiere conexión a Internet. La CLI mantiene oculta la contraseña durante la entrada. Cargo descarga las dependencias en la primera compilación.

## Ediciones y licencia

El proyecto sigue un modelo *open core*: el motor y las herramientas básicas son software libre, y las funciones para empresas tienen una licencia comercial.

| Edición | Licencia | Incluye |
|---|---|---|
| **Community** | [Apache-2.0](LICENSE) | Motor de análisis, diccionarios, módulo WebAssembly, consulta de filtraciones, información personal, generador, CLI `password-strength-checker` y ventana de escritorio |
| **Enterprise** | [Comercial](enterprise/LICENSE) | Todo lo anterior y además políticas de seguridad TOML, modo `audit` para CI/CD, exportación de informes JSON, CSV, HTML, PDF y Markdown, CLI `password-strength-enterprise` y ventana con políticas y exportación |

Todo el repositorio está bajo Apache-2.0 salvo la carpeta [`enterprise/`](enterprise/). Su código es público para que se pueda auditar y se puede evaluar durante 30 días; el uso en producción, en CI/CD o para informes de cumplimiento requiere una suscripción. Las atribuciones de los datos de terceros están en [`NOTICE`](NOTICE).

### Avisos de terceros

Las dependencias de Rust usan licencias permisivas (MIT, Apache-2.0, BSD, ISC, Zlib y otras), que permiten vender las dos ediciones siempre que sus textos acompañen a cada binario. [`THIRD-PARTY-NOTICES`](THIRD-PARTY-NOTICES) los reúne y va incluido en los propios programas: `--licenses` lo muestra en la terminal y la pestaña **About** de la ventana, junto con la licencia de la edición y [`NOTICE`](NOTICE). Excluye las dependencias que solo se usan en pruebas o al compilar.

[`deny.toml`](deny.toml) define las licencias aceptadas y el CI ejecuta `cargo deny`, que rechaza cualquier dependencia con otra licencia, de un origen desconocido o con una vulnerabilidad conocida. Al cambiar las dependencias, regenera los avisos; el CI falla si no están al día:

```bash
cargo install --locked cargo-deny
cargo install --locked cargo-about --features cli
cargo deny --workspace check
cargo about generate --locked --fail --workspace --all-features about.hbs -o THIRD-PARTY-NOTICES
```

La consulta de filtraciones usa [Pwned Passwords](https://haveibeenpwned.com/Passwords), cuyas [condiciones de uso](https://haveibeenpwned.com/TermsOfUse) permiten usarlo en productos comerciales y no exigen atribución; aun así, `NOTICE` y la pestaña **About** lo citan. Las peticiones se identifican con el `User-Agent` `password-strength-checker/VERSIÓN`, como recomienda la API.

## Descargar

Cada versión publica en [GitHub Releases](https://github.com/ikeerr07/password-strength-checker/releases) los programas listos para usar en Linux (x86_64), Windows (x86_64) y macOS (Apple Silicon e Intel), con un archivo por edición:

| Archivo | Contiene |
|---|---|
| `password-strength-checker-VERSIÓN-SISTEMA` | Edición Community: `password-strength-checker` (terminal) y `password-strength-checker-gui` (ventana) |
| `password-strength-enterprise-VERSIÓN-SISTEMA` | Edición Enterprise: `password-strength-enterprise` (terminal) y `password-strength-enterprise-gui` (ventana) |

Comprueba la descarga con `SHA256SUMS`, por ejemplo con `sha256sum --check --ignore-missing SHA256SUMS`. Los binarios aún no están firmados: en macOS, quita la cuarentena con `xattr -d com.apple.quarantine ARCHIVO`; en Windows, SmartScreen puede pedir confirmación. Los cambios de cada versión están en [`CHANGELOG.md`](CHANGELOG.md).

## Ejecutar

Funciona en Linux, Windows y macOS. Requisitos de compilación: Rust 1.85 o posterior, Cargo y un compilador de C para la dependencia de TLS:

| Sistema | Compilador de C |
|---|---|
| Linux | GCC o Clang, por ejemplo con el paquete `build-essential` |
| Windows | Herramientas de compilación de C++ de Visual Studio (MSVC), que también pide `rustup` al instalar Rust. En Windows x86_64 se usan los objetos NASM precompilados de `aws-lc-sys`, así que no hace falta instalar NASM. |
| macOS | Herramientas de línea de comandos de Xcode: `xcode-select --install` |

```bash
cargo run
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets
```

Desde la raíz del proyecto, `cargo run` abre la interfaz gráfica. Para analizar una contraseña en la terminal, usa `cargo run -p password-strength-checker`, y para la edición Enterprise, `cargo run -p password-strength-enterprise`. Para compilar todos los binarios en modo optimizado, usa `cargo build --release --workspace`.

## Interfaz gráfica

```bash
cargo run
cargo run -p password-strength-desktop --features enterprise
```

La segunda orden abre la edición Enterprise, que añade la carga de políticas y la exportación de informes. La ventana usa OpenGL y, en la edición Enterprise, los diálogos de archivos nativos de cada sistema:

- **Linux**: sesión Wayland o X11. Los diálogos de archivos usan un portal XDG con selector de archivos o Zenity.
- **Windows**: en las compilaciones optimizadas (`--release`) se abre solo la ventana, sin consola.
- **macOS**: compatible con procesadores Intel y Apple Silicon.

El workflow de CI compila y prueba el proyecto en los tres sistemas.

- **Analyze** abre el evaluador. Escribe una contraseña y pulsa Enter o **Analyze**. El campo empieza oculto y **Show password** alterna la visibilidad. **Analyze and check breaches** analiza y activa la consulta de filtraciones. La ventana vacía la contraseña y los campos personales al terminar el análisis local.
- El resultado muestra el nivel de fortaleza con su puntuación, un **mapa de intentos**, lo que conviene cambiar y los detalles (filtraciones, datos personales, política y entropía). El mapa es una barra con una celda por carácter que colorea cada tramo según cómo lo adivinaría un atacante: por un patrón (palabra común, año, teclado, repetición…) o carácter a carácter. Solo usa la longitud y la categoría de cada tramo, nunca los caracteres, y no aparece en los informes exportados.
- **About** muestra la versión, la edición, el aviso sobre Pwned Passwords y las licencias.
- **Generate** permite elegir entre 16 y 256 caracteres, con 24 por defecto, y decidir si se incluyen símbolos. Pulsa **Generate password** y usa **Copy password** para enviarlo al portapapeles y vaciar el campo generado. También se vacía al cambiar de pestaña.

El análisis y la generación funcionan localmente. Puedes usar Tab para cambiar de control. La ventana sigue el tema claro u oscuro del sistema y usa las fuentes Atkinson Hyperlegible, diseñadas para que no se confundan caracteres como `l 1 I` o `0 O`; sus licencias están en [`desktop/assets/fonts/`](desktop/assets/fonts/). Si editas la contraseña analizada, el resultado y cualquier consulta de filtraciones anterior quedan descartados.

## Privacidad

Las contraseñas se analizan en tu equipo y nunca se guardan ni se envían. No hay telemetría, analítica ni cuentas. Lo único que sale del equipo es la consulta opcional de filtraciones: cinco caracteres del hash, y solo cuando la pides. La [política de privacidad](PRIVACY.md), en español e inglés, explica qué se envía, a quién y cuándo. También se consulta con `--privacy` y en la pestaña **About**. Es un borrador pendiente de revisión legal.

## Comprobar filtraciones

```bash
cargo run -p password-strength-checker -- --check-breaches
cargo run -p password-strength-checker -- --help
```

En la ventana, introduce la contraseña y pulsa **Analyze & check breaches**. En la CLI, la consulta se realiza después de introducir la contraseña cuando activas el indicador. La aplicación calcula el hash SHA-1 en memoria y envía a Pwned Passwords únicamente sus cinco primeros caracteres hexadecimales por HTTPS. Solicita relleno en la respuesta y compara el sufijo localmente. [Documentación de Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords)

El informe indica si la contraseña aparece en el conjunto consultado, si no hay coincidencias, si la consulta falló o si se omitió. Una coincidencia muestra una advertencia y recomienda cambiar la contraseña donde se utilice. La puntuación local se presenta también cuando la consulta falla o agota su tiempo de espera de cinco segundos. Una búsqueda sin coincidencias solo informa sobre el conjunto consultado.

## Generar contraseñas

```bash
cargo run -p password-strength-checker -- generate
cargo run -p password-strength-checker -- generate --length 32 --no-symbols
```

Por defecto, `generate` produce 24 caracteres del conjunto de letras ASCII, dígitos y símbolos. `--length` admite valores de 16 a 256 y `--no-symbols` restringe la salida a letras y dígitos. Cada posición se elige uniformemente con la fuente aleatoria del sistema operativo.

El comando escribe la contraseña seguida de un salto de línea en la salida estándar. Los errores van a la salida de error. La generación funciona sin conexión y no guarda la contraseña.

## Información personal opcional

En la ventana, abre **Personal information (optional)**, rellena los campos que quieras comprobar y pulsa **Analyze**. En la terminal, usa:

```bash
cargo run -p password-strength-checker -- --personal-info
```

Puedes dejar cualquier campo vacío. La herramienta compara los valores localmente y el resultado solo muestra categorías. Distingue entre una comprobación omitida, una comprobación sin coincidencias y una detección.

- Nombres, apellidos, usuarios y correos se comparan ignorando mayúsculas y separadores. Se reconocen las sustituciones leetspeak del detector de patrones. Para evitar coincidencias triviales se requieren al menos cuatro letras o números por término. El correo se busca completo y también por su parte anterior a `@` si alcanza ese mínimo. El dominio por sí solo no cuenta.
- Para fechas de nacimiento, introduce una fecha válida `YYYY-MM-DD` o `DD-MM-YYYY` con `-`, `/` o `.`, o `YYYYMMDD` sin separadores. Se busca la fecha completa en ambos órdenes y con los mismos formatos de separación. Un año aislado no cuenta.
- Los datos introducidos se mantienen en memoria y no se guardan ni se transmiten. Si usas también `--check-breaches`, solo se consulta el prefijo del hash de la contraseña como en la comprobación habitual.

## Política de seguridad

*Edición Enterprise.* Guarda los requisitos en un archivo TOML. Este ejemplo exige una longitud mínima de 15 caracteres, al menos un carácter de cada categoría y una comprobación de información personal.

```toml
[password_policy]
min_length = 15
min_uppercase = 1
min_lowercase = 1
min_numbers = 1
min_symbols = 1
allow_common_passwords = false
allow_personal_information = false
```

En la ventana, abre **Security policy (optional)**, pulsa **Open policy…** y elige el archivo TOML. La aplicación muestra el archivo cargado y los requisitos incumplidos junto a la puntuación. En la terminal puedes combinar la política con la comprobación opcional de información personal:

```bash
cargo run -p password-strength-enterprise -- --policy policy.toml --personal-info
```

La tabla `[password_policy]` es obligatoria. Los mínimos omitidos valen 0 y aceptan enteros entre 0 y 65535. Los permisos omitidos valen `true`. La longitud cuenta valores escalares Unicode. Las letras mayúsculas y minúsculas y los caracteres numéricos se cuentan según Unicode. Los símbolos se cuentan como signos de puntuación ASCII. La regla de contraseñas comunes usa la lista local de contraseñas filtradas, incluidas las coincidencias leetspeak. Las palabras de diccionario y los nombres bajan la puntuación, pero no incumplen esta regla.

El informe muestra `PASSED`, `FAILED` o `INCOMPLETE` junto a la puntuación habitual. Si la comprobación personal es obligatoria pero se omitió, el informe indica el requisito pendiente. Cuando también hay un incumplimiento confirmado, el estado es `FAILED` y se muestran ambos hallazgos.

## Exportar un informe

*Edición Enterprise.* En la ventana, analiza una contraseña y abre **Export audit report**. Selecciona un formato, pulsa **Save report…** y elige la carpeta y el nombre del archivo. La ventana sugiere un nombre y utiliza la extensión del formato seleccionado. En modo interactivo desde la CLI:

```bash
cargo run -p password-strength-enterprise -- --export pdf --output audit.pdf
```

Puedes combinarlo con `--policy policy.toml`, `--personal-info` o `--check-breaches`. El informe de la ventana incluye el resultado de la consulta si la realizaste. Si la omitiste, figura como no consultada. Los formatos disponibles son JSON, CSV, HTML, PDF y Markdown. La exportación no sobrescribe archivos existentes.

Los informes incluyen puntuación, clasificación, entropía ajustada, patrones, estado de filtraciones, resultado de política y recomendaciones. No contienen la contraseña, su hash, el prefijo del hash ni los datos personales facilitados. El JSON incluye `schema_version` para consumidores externos. El CSV usa una fila por análisis y codifica las listas de patrones y recomendaciones como JSON dentro de sus columnas.

## Automatizar auditorías

*Edición Enterprise.* `audit` lee una única línea UTF-8 de una entrada estándar redirigida o una tubería. Acepta LF o CRLF como final de línea y conserva los espacios de la contraseña. Por defecto escribe JSON en la salida estándar. Usa `--format` para cambiar de formato y `--output` para guardar en un archivo nuevo. Los mensajes de diagnóstico salen por stderr.

```bash
cargo build --locked -p password-strength-enterprise
printf '%s\n' 'vQ7!xR9^fZ6$mK2#' | target/debug/password-strength-enterprise audit --policy policy.toml
```

La entrada del ejemplo es ficticia. Para integrar la CLI en CyberGuard AI u otra aplicación, invoca el binario con `audit --policy PATH`, envía la entrada por stdin, lee el JSON y comprueba el código de salida. `--check-breaches` activa una consulta HTTPS opcional. El modo no interactivo no pide datos personales. Si la política exige esa comprobación, el informe indica el requisito pendiente y el código es 3.

| Código | Significado |
|---:|---|
| 0 | Política superada |
| 1 | Política incumplida |
| 2 | Contraseña encontrada en filtraciones conocidas |
| 3 | Error de ejecución o comprobación requerida sin resultado |

La prioridad, si coinciden estados, es **3 → 2 → 1 → 0**. Por ejemplo, una coincidencia en filtraciones gana frente a un incumplimiento de política, y una evaluación requerida incompleta tiene prioridad sobre ambos.

### GitHub Actions y GitLab CI

El [workflow de GitHub Actions](.github/workflows/audit.yml) ejecuta las pruebas del workspace y verifica los códigos 0, 1 y 3 con entradas ficticias. Las pruebas unitarias simulan respuestas de filtraciones para cubrir también el código 2.

Ejemplo para `.gitlab-ci.yml`:

```yaml
password-audit:
  image: rust:1
  script:
    - cargo build --locked -p password-strength-enterprise
    - printf '[password_policy]\nmin_length = 15\nallow_common_passwords = false\n' > ci-policy.toml
    - printf '%s\n' 'vQ7!xR9^fZ6$mK2#' | target/debug/password-strength-enterprise audit --policy ci-policy.toml
```

Los ejemplos en ambos servicios usan únicamente entradas ficticias. [Sintaxis de GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) · [Sintaxis de GitLab CI](https://docs.gitlab.com/ci/yaml/)

## Protección en memoria

- La terminal y la ventana usan `secrecy::SecretBox<String>` para la contraseña, los datos personales y las contraseñas generadas. Acceder al texto requiere `ExposeSecret` o `ExposeSecretMut`.
- El motor toma prestada la contraseña. Las representaciones temporales de patrones, datos personales y entropía, la entrada de `audit` y los bytes aleatorios del generador se sobrescriben con `zeroize` al descartarse. Las fechas personales se comparan directamente, sin crear cadenas con cada variante.
- Una consulta de filtraciones se prepara antes de descartar la contraseña. El hash binario SHA-1 se borra al separar el prefijo y el sufijo, y ambos fragmentos se limpian al finalizar la consulta. El hilo de red recibe esos fragmentos protegidos. En la ventana, después del análisis local quedan el informe y, si solicitaste la consulta, sus datos temporales hasta que termine.
- Los controles de texto oculto de la ventana entregan al historial y al diseño del editor solo la máscara. Las acciones explícitas de mostrar y copiar una contraseña entregan texto al sistema gráfico o al portapapeles.

La limpieza abarca los buffers controlados por la aplicación. La terminal, los eventos de la interfaz, el portapapeles, las bibliotecas externas, las copias temporales del compilador, la memoria de intercambio y los volcados pueden tener sus propias copias. [zeroize](https://docs.rs/zeroize/latest/zeroize/) · [secrecy](https://docs.rs/secrecy/latest/secrecy/)

Si usas el SDK, `evaluate(&str)` toma prestada la entrada. Protege y limpia los buffers que controles antes y después de llamar al motor. Las cadenas de JavaScript y las copias del puente WebAssembly quedan fuera de esta limpieza. Los campos de `PersonalInfo` y el resultado de `generate` usan `secrecy::SecretBox<String>`. Puedes crear un campo desde un `String` con `Box::new(texto).into()`; para acceder a una contraseña generada, importa `secrecy::ExposeSecret`.

## Arquitectura

- `lib.rs`: expone el evaluador local que comparten la CLI y la ventana.
- `desktop/src/main.rs`: ventana de escritorio y estado del formulario.
- `main.rs`: opciones de la CLI Community.
- `cli.rs`: entrada oculta, informe de terminal sin contraseña ni fragmentos de esta y generador; lo comparten las dos CLI.
- `breaches.rs`: consulta opcional y comparación local con las respuestas de Pwned Passwords.
- `password_check.rs`: `evaluate(&str)` devuelve el análisis completo como datos.
- `length.rs`: longitud por valores escalares Unicode; 0–7, 8–14, 15–19, 20+.
- `complexity.rs`: cuatro categorías, puntuación de 0 a 4; letras y números Unicode, puntuación ASCII.
- `dictionaries.rs`: carga de los diccionarios ordenados de `data/` y consulta del rango de cada palabra.
- `entropy.rs`: estimación en bits a partir del alfabeto inferido y entropía ajustada según el modelo de intentos.
- `guesses.rs`: modelo de intentos; coste de cada patrón y elección de la descomposición más barata.
- `patterns.rs`: catálogo de detectores con sus etiquetas y recomendaciones; informa de los patrones que usa la descomposición más barata y de su cobertura.
- `patterns_helper.rs`: diez detectores con el coste en intentos de cada coincidencia, sus pruebas y las representaciones compartidas de la contraseña (minúsculas, leetspeak, al revés y sin tildes).
- `scoring.rs`: puntuación a partir de la entropía ajustada y recomendaciones.

En `enterprise/src/`, con licencia comercial:

- `policies.rs`: políticas TOML y su evaluación.
- `export.rs` y `reporting/`: datos permitidos del informe y exportadores.
- `main.rs` y `audit.rs`: CLI Enterprise, entrada no interactiva y códigos de salida.
- `desktop/`: controles de política y exportación de la ventana.

## Criterios de detección

| Detector | Regla | Intentos estimados |
|---|---|---|
| Numeric | 4+ dígitos ASCII consecutivos, ascendentes o descendentes, sin salto de 9 a 0 | Inicios posibles (4 si empieza en 0, 1 o 9; si no, 10) × longitud, ×2 si es descendente |
| Alphabetic | 4+ letras ASCII consecutivas, ignorando mayúsculas | Inicios posibles (4 si empieza en a o z; si no, 26) × longitud, ×2 si es descendente, × variantes de mayúsculas |
| RepeatedChar | 4+ caracteres iguales consecutivos | Coste del carácter × número de copias |
| KeyboardPatterns | 4+ caracteres de rutas de teclado predefinidas, en ambos sentidos | (longitud − 1) × 94 teclas × 4,6 vecinas, × variantes de mayúsculas |
| Common | Contraseñas filtradas y por defecto (zxcvbn y una lista integrada con términos en español), tal cual o escritas al revés | Posición en la lista × variantes de mayúsculas, ×2 al revés |
| Dates | Años 1900–2099; fechas válidas YYYYMMDD, DDMMYYYY, DDMMYY y YYMMDD; YYYY-MM-DD, DD-MM-YYYY y DD-MM-YY con separadores - / .; dos dígitos sueltos (1950–2029) justo después de una letra y al final o antes de un símbolo, como en `nombre85!` | Año: distancia a 2026 (mínimo 20). Fecha: año × 365, ×4 con separadores. Los años de dos dígitos 00–49 se leen como 20xx y 50–99 como 19xx |
| RepeatedPatt | Dos o más copias adyacentes de un bloque de 2–8 caracteres no todos iguales, o un bloque de 4+ caracteres que copia una parte anterior de la contraseña | Adyacentes: coste del bloque según el propio modelo × número de copias. Copia anterior: una opción por posición previa |
| Leetspeak | Contraseñas filtradas tras sustituciones predefinidas | Como Common, × variantes de las sustituciones |
| DictionaryWords | Palabras frecuentes en inglés: tal cual, con sustituciones, al revés o con tildes y diéresis en las vocales | Posición en la lista × variantes de mayúsculas y de sustituciones; ×2 al revés o con tildes |
| Names | Nombres y apellidos de España (INE) y EE. UU. (censo), con las mismas variantes | Como DictionaryWords |

Estas reglas son heurísticas. Un año aparente puede formar parte de un número aleatorio y una palabra común puede aparecer en una frase larga. Las palabras tienen al menos 4 caracteres y se comparan en minúsculas; los diccionarios incluyen una variante sin tildes ni eñes. El informe muestra solo las categorías que usa la descomposición más barata, es decir, las que bajan la estimación, y cuántos caracteres cubren en total. Una coincidencia que no abarata la estimación no se muestra. Cada valor escalar Unicode cuenta una vez en la cobertura. El teclado, los diccionarios y las sustituciones leetspeak son limitados. Las fuentes y licencias de los diccionarios están en [`data/SOURCES.md`](data/SOURCES.md).

Las variantes de mayúsculas valen 1 si la palabra está en minúsculas y 2 si solo lleva mayúscula la primera o la última letra o si está entera en mayúsculas. En otras mezclas se suman todas las formas de colocar la categoría minoritaria. Las sustituciones leetspeak siguen la misma regla para cada carácter sustituido frente a la letra original.

## Score

El motor estima cuántos intentos necesitaría un atacante que conoce los patrones anteriores. Cada coincidencia tiene un coste en intentos y cada carácter fuera de un patrón se adivina por fuerza bruta con el alfabeto inferido. De todas las formas de dividir la contraseña en patrones y caracteres sueltos, se elige la que requiere menos intentos, porque es la que probaría primero un atacante. El enfoque sigue a [zxcvbn](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/wheeler), simplificado. Un patrón que no ocupa toda la contraseña cuesta al menos 50 intentos, para que trocearla en muchos patrones baratos no salga gratis.

La puntuación es un punto por cada bit de la entropía ajustada, `log₂(intentos)`, redondeada hacia abajo y limitada a 100. Una entrada vacía puntúa 0. Se aplica un máximo de 19 puntos por debajo de 8 caracteres y de 59 entre 8 y 14. Los rangos 0–19, 20–39, 40–59, 60–79 y 80–100 corresponden a Very Weak, Weak, Fair, Strong y Very Strong.

Ejemplos ficticios

| Entrada de prueba | Bits ajustados | Puntuación | Motivo |
|---|---:|---:|---|
| `password` | 0.0 | 0 | Es la primera contraseña de la lista y ocupa toda la entrada. |
| `Password123!` | 16.8 | 16 | `password123` es una contraseña filtrada; la mayúscula inicial solo duplica su coste. |
| `Password1234567890!` | 17.8 | 17 | `Password` y `1234567890` están entre las contraseñas filtradas; solo `!` queda fuera. |
| `Barcelona2024!` | 23.3 | 23 | Una contraseña filtrada, un año reciente y un símbolo. |
| `correcthorsebatterystaple` | 45.5 | 45 | Cuatro palabras frecuentes: una frase de contraseña, pero predecible. |
| `aBcD!zK9*Xf2!rU8^mQ5` | 112.2 | 100 | La secuencia alfabética abarata cuatro posiciones y el resto es aleatorio. |
| `aBcDeFgH*Xf2!rU8^mQ5` | 91.0 | 91 | Con la misma longitud, la secuencia ocupa ocho posiciones. |
| `zK9*Xf2!` | 52.4 | 52 | Sin patrones, la entropía ajustada coincide con la estimada. |

La puntuación es una estimación relativa según las reglas y el diccionario del proyecto. Su validación frente a zxcvbn está en [`docs/validation.md`](docs/validation.md). El modelo desconoce el contexto de la contraseña y abarca un conjunto limitado de patrones: una palabra que no está en los diccionarios se cuenta como caracteres aleatorios. El resultado de la comprobación de filtraciones se muestra por separado. Se recomienda usar contraseñas únicas generadas aleatoriamente y MFA.

## Estimación de entropía

La CLI y la ventana muestran esta estimación local junto a la puntuación de 0 a 100. El tamaño del alfabeto `A` suma 26 por cada grupo ASCII de minúsculas o mayúsculas presente, 10 si hay dígitos, 32 si hay signos de puntuación ASCII y 1 si hay espacios ASCII. Cada valor escalar distinto fuera de estos grupos añade una opción al alfabeto. Por ejemplo, dos apariciones de `é` añaden una sola opción, al igual que dos apariciones del mismo emoji.

- **Entropía estimada**. Longitud en valores escalares Unicode multiplicada por `log₂(A)`. Supone que todos los caracteres se eligen al azar.
- **Entropía ajustada**. `log₂` del número mínimo de intentos según el modelo de la sección anterior. Nunca supera la estimada, porque adivinar todos los caracteres por fuerza bruta es una de las divisiones posibles.
- **Penalización por patrones**. Diferencia entre ambas, después de redondearlas a un decimal. Una entrada vacía muestra `0.0` en los tres valores.

Por ejemplo, la entrada ficticia `Password123!` muestra **78.7 bits** estimados, **61.9 bits** de penalización y **16.8 bits** ajustados. Los costes de cada patrón son aproximaciones. La entropía real depende de cómo se eligió la contraseña, y el resultado del informe no predice un tiempo de descifrado. [NIST SP 800-63B-4, apéndice sobre fortaleza de contraseñas](https://pages.nist.gov/800-63-4/sp800-63b/passwords/)

## Reutilizar el motor

### Desde Rust

Añade el paquete raíz a las dependencias de tu aplicación. Desactivar las opciones por defecto permite compilar solo el motor, sin dependencias de terminal, interfaz gráfica o red.

```toml
[dependencies]
password-strength-checker = { git = "https://github.com/ikeerr07/password-strength-checker.git", default-features = false }
```

```rust
use password_strength_checker::evaluate;

let analysis = evaluate("Password123!");
assert!(analysis.security.score < 60);
assert!(analysis.patterns.covered_chars > 0);
```

`PasswordAnalysis` ofrece resultados estructurados de longitud, complejidad, patrones, entropía y puntuación. La API de Rust también permite comprobar información personal proporcionada explícitamente. Las políticas TOML y los informes están en el paquete `password-strength-enterprise`. Genera la documentación local con `cargo doc -p password-strength-checker --no-default-features --lib --open`.

### Desde WebAssembly

Instala el objetivo de Rust y la versión de `wasm-bindgen-cli` que coincide con `wasm-bindgen` en `Cargo.lock`. Desde la raíz:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo build --locked -p password-strength-checker --lib --no-default-features --features wasm,dictionaries --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-dir target/password-checker-web target/wasm32-unknown-unknown/release/password_strength_checker.wasm
```

Sirve los archivos generados desde el mismo origen que tu página e importa el módulo JavaScript:

```js
import init, { evaluatePassword } from "./password_strength_checker.js";

await init();
const result = evaluatePassword("Password123!");
try {
  console.log(result.score, result.status, result.patterns());
} finally {
  result.free();
}
```

El puente ejecuta el mismo evaluador local que usan la CLI y la ventana. Devuelve los resultados del análisis sin incluir la contraseña. Con los diccionarios, el módulo ocupa unos 780 KB (350 KB comprimido con gzip). Sin la opción `dictionaries` ocupa unos 140 KB (50 KB con gzip), pero solo reconoce la lista integrada de contraseñas comunes y puntúa más alto las palabras y nombres. [Guía de wasm-bindgen](https://wasm-bindgen.github.io/wasm-bindgen/reference/cli.html)

## Publicar una versión

Las versiones siguen el [versionado semántico](https://semver.org/lang/es/). Para publicar una:

1. Cambia `version` en `Cargo.toml`, `desktop/Cargo.toml` y `enterprise/Cargo.toml`, ejecuta `cargo update -w` y regenera `THIRD-PARTY-NOTICES`.
2. Añade a `CHANGELOG.md` la sección `## [VERSIÓN] - FECHA`; será el texto de la release.
3. Fusiona el cambio en `main`, crea la etiqueta y súbela: `git tag v0.2.0 && git push origin v0.2.0`.

El workflow [`release.yml`](.github/workflows/release.yml) comprueba que la etiqueta, los `Cargo.toml` y `CHANGELOG.md` coinciden, compila en los tres sistemas con [`scripts/build-release.sh`](scripts/build-release.sh) y publica los archivos con `SHA256SUMS`. Las PRs que cambian ese proceso ejecutan la compilación sin publicar nada.

## Pruebas

Los tests unitarios comprueban los límites de longitud, las categorías de complejidad, los diez detectores, las puntuaciones y la estimación en bits. Las pruebas que dependen del contenido de los diccionarios solo se ejecutan con la opción `dictionaries`; el workflow también ejecuta la biblioteca sin ella. La comprobación de filtraciones se prueba con respuestas simuladas y contraseñas ficticias, sin acceso a la red.

[`tests/validation.rs`](tests/validation.rs) evalúa un conjunto de 84 contraseñas clasificadas por categorías ([`tests/validation/passwords.tsv`](tests/validation/passwords.tsv)): contraseñas filtradas, construcciones predecibles, frases de contraseña y cadenas aleatorias. Comprueba que cada categoría obtiene la clasificación esperada y compara los resultados con [zxcvbn](https://github.com/shssoichiro/zxcvbn-rs), que solo se usa en las pruebas: la correlación de Spearman debe ser al menos 0,85, lo que zxcvbn adivina en un millón de intentos no puede superar Weak y lo que aquí es Very Strong también debe serlo para zxcvbn. El informe completo está en [`docs/validation.md`](docs/validation.md) y se regenera con `cargo run -p password-strength-checker --example validation_report > docs/validation.md`. `Cargo.lock` fija las versiones de las dependencias.
