# Validación del estimador

Generado con `cargo run --example validation_report > docs/validation.md` a partir de [`tests/validation/passwords.tsv`](../tests/validation/passwords.tsv). La prueba [`tests/validation.rs`](../tests/validation.rs) comprueba las mismas condiciones en cada ejecución de `cargo test`.

## Resumen

| Categoría | Esperado | Contraseñas | Cumplen |
|---|---|---:|---:|
| `leaked` | Very Weak | 32 | 32 |
| `predictable` | Very Weak o Weak | 31 | 31 |
| `passphrase` | Fair o Strong | 6 | 6 |
| `random_short` | Very Weak o Fair | 5 | 5 |
| `random` | Very Strong | 7 | 7 |
| `known_gap` | Sin expectativa | 3 | — |

Correlación de Spearman entre los bits ajustados y los de zxcvbn, sin `known_gap`: **0.915** (81 contraseñas).

zxcvbn cuenta cada carácter suelto como 10 opciones; este motor usa el alfabeto inferido de la contraseña. Por eso las contraseñas aleatorias tienen más bits aquí, y la comparación usa el orden de las contraseñas y no sus valores. Las diferencias más grandes en el otro sentido se deben a los diccionarios en español, que zxcvbn no tiene.

## Resultados

| Categoría | Contraseña | Puntuación | Estado | Bits | zxcvbn (0–4) | Bits zxcvbn | Nota |
|---|---|---:|---|---:|---:|---:|---|
| `leaked` | `123456` | 0 | Very Weak | 0.0 | 0 | 1.0 |  |
| `leaked` | `password` | 0 | Very Weak | 0.0 | 0 | 1.6 |  |
| `leaked` | `12345678` | 1 | Very Weak | 1.6 | 0 | 2.0 |  |
| `leaked` | `qwerty` | 2 | Very Weak | 2.0 | 0 | 2.3 |  |
| `leaked` | `123456789` | 2 | Very Weak | 2.3 | 0 | 2.6 |  |
| `leaked` | `111111` | 3 | Very Weak | 3.0 | 0 | 3.2 |  |
| `leaked` | `1234567` | 3 | Very Weak | 3.2 | 0 | 3.3 |  |
| `leaked` | `dragon` | 3 | Very Weak | 3.3 | 0 | 3.5 |  |
| `leaked` | `123123` | 3 | Very Weak | 3.5 | 0 | 3.6 |  |
| `leaked` | `baseball` | 3 | Very Weak | 3.6 | 0 | 3.7 |  |
| `leaked` | `abc123` | 3 | Very Weak | 3.7 | 0 | 3.8 |  |
| `leaked` | `football` | 3 | Very Weak | 3.5 | 0 | 3.9 |  |
| `leaked` | `monkey` | 3 | Very Weak | 3.2 | 0 | 4.0 |  |
| `leaked` | `letmein` | 2 | Very Weak | 2.6 | 0 | 4.1 |  |
| `leaked` | `shadow` | 4 | Very Weak | 4.1 | 0 | 4.2 |  |
| `leaked` | `master` | 4 | Very Weak | 4.2 | 0 | 4.2 |  |
| `leaked` | `696969` | 4 | Very Weak | 4.2 | 0 | 4.3 |  |
| `leaked` | `mustang` | 4 | Very Weak | 4.3 | 0 | 4.4 |  |
| `leaked` | `superman` | 4 | Very Weak | 4.7 | 0 | 4.8 |  |
| `leaked` | `iloveyou` | 3 | Very Weak | 3.0 | 0 | 5.6 |  |
| `leaked` | `trustno1` | 5 | Very Weak | 5.2 | 0 | 5.2 |  |
| `leaked` | `sunshine` | 3 | Very Weak | 3.6 | 0 | 5.6 |  |
| `leaked` | `princess` | 5 | Very Weak | 5.9 | 0 | 5.9 |  |
| `leaked` | `starwars` | 5 | Very Weak | 5.7 | 0 | 5.7 |  |
| `leaked` | `welcome` | 2 | Very Weak | 2.3 | 0 | 6.8 |  |
| `leaked` | `admin` | 1 | Very Weak | 1.6 | 0 | 9.5 |  |
| `leaked` | `qwertyuiop` | 4 | Very Weak | 4.5 | 0 | 4.5 |  |
| `leaked` | `1q2w3e4r` | 7 | Very Weak | 7.6 | 0 | 7.6 |  |
| `leaked` | `zaq12wsx` | 8 | Very Weak | 8.9 | 0 | 8.9 |  |
| `leaked` | `000000` | 4 | Very Weak | 4.4 | 0 | 5.1 |  |
| `leaked` | `contraseña` | 3 | Very Weak | 3.7 | 2 | 25.5 | lista integrada en español |
| `leaked` | `usuario` | 3 | Very Weak | 3.9 | 2 | 23.3 | lista integrada en español |
| `predictable` | `Password123!` | 16 | Very Weak | 16.8 | 1 | 15.0 | contraseña filtrada con sufijo |
| `predictable` | `P@ssw0rd2024` | 11 | Very Weak | 11.3 | 1 | 13.9 | leetspeak y año |
| `predictable` | `Qwerty123!` | 15 | Very Weak | 15.4 | 1 | 14.2 | teclado y dígitos |
| `predictable` | `Summer2024!` | 19 | Very Weak | 19.4 | 2 | 24.7 | palabra, año y símbolo |
| `predictable` | `Football#1` | 18 | Very Weak | 18.8 | 1 | 14.3 |  |
| `predictable` | `Monkey2023` | 11 | Very Weak | 11.3 | 1 | 13.9 |  |
| `predictable` | `Dragon!2020` | 17 | Very Weak | 17.8 | 2 | 23.3 |  |
| `predictable` | `Sunshine1!` | 18 | Very Weak | 18.8 | 1 | 14.8 |  |
| `predictable` | `abcd1234` | 7 | Very Weak | 7.8 | 0 | 7.8 | secuencias |
| `predictable` | `aaaa1111` | 12 | Very Weak | 12.6 | 1 | 12.6 | repeticiones |
| `predictable` | `Admin2025!` | 17 | Very Weak | 17.8 | 3 | 26.6 |  |
| `predictable` | `Contraseña1` | 11 | Very Weak | 11.6 | 3 | 29.8 |  |
| `predictable` | `Barcelona2024!` | 23 | Weak | 23.3 | 3 | 26.7 |  |
| `predictable` | `Barcelona2024!Barcelona` | 28 | Weak | 28.9 | 4 | 39.9 | copia de un bloque anterior |
| `predictable` | `B4rc3l0n4!` | 20 | Weak | 20.7 | 1 | 18.4 | leetspeak |
| `predictable` | `Realmadrid1902` | 19 | Very Weak | 19.5 | 2 | 20.5 |  |
| `predictable` | `Primavera2025!` | 27 | Weak | 27.0 | 3 | 27.4 |  |
| `predictable` | `Madrid.2023` | 21 | Weak | 21.6 | 3 | 26.7 | apellido y año |
| `predictable` | `Fernandez1985!` | 17 | Very Weak | 17.8 | 2 | 26.3 | apellido y año |
| `predictable` | `Garcia1234` | 11 | Very Weak | 11.3 | 1 | 13.9 | apellido y secuencia |
| `predictable` | `Lopez.1990` | 17 | Very Weak | 17.8 | 2 | 23.6 |  |
| `predictable` | `MariaCarmen1975` | 11 | Very Weak | 11.7 | 3 | 26.6 | nombre compuesto y año |
| `predictable` | `MaríaCarmen!` | 13 | Very Weak | 13.5 | 3 | 30.4 | nombre con tilde |
| `predictable` | `José1985` | 11 | Very Weak | 11.3 | 2 | 19.9 | nombre con tilde y año |
| `predictable` | `Unai90` | 14 | Very Weak | 14.7 | 1 | 19.9 | nombre y año de dos dígitos |
| `predictable` | `Lucia85!` | 18 | Very Weak | 18.2 | 2 | 20.8 | nombre y año de dos dígitos |
| `predictable` | `Laura150385` | 19 | Very Weak | 19.5 | 2 | 20.5 | nombre y fecha DDMMYY |
| `predictable` | `pepe25/12/90` | 26 | Weak | 26.0 | 2 | 24.3 | nombre y fecha con separadores |
| `predictable` | `drowssap` | 1 | Very Weak | 1.0 | 0 | 2.3 | contraseña al revés |
| `predictable` | `ilovelaura` | 16 | Very Weak | 16.5 | 1 | 19.0 | frase común y nombre |
| `predictable` | `Familia.Garcia.2024` | 38 | Weak | 38.1 | 4 | 43.7 |  |
| `passphrase` | `correcthorsebatterystaple` | 45 | Fair | 45.5 | 4 | 48.0 | cuatro palabras frecuentes en inglés |
| `passphrase` | `purple monkey dishwasher river` | 59 | Fair | 59.2 | 4 | 63.6 | cuatro palabras con espacios |
| `passphrase` | `table window garden coffee` | 52 | Fair | 52.6 | 4 | 62.8 |  |
| `passphrase` | `Orange-Guitar-Planet-Silver` | 53 | Fair | 53.4 | 4 | 59.6 | con mayúsculas y guiones |
| `passphrase` | `mountain bicycle thunder pencil ocean` | 65 | Strong | 65.1 | 4 | 83.9 | cinco palabras |
| `passphrase` | `casa perro mesa luna` | 55 | Fair | 55.3 | 4 | 62.9 | palabras en español presentes como contraseñas o apellidos |
| `random_short` | `oC2vaK` | 19 | Very Weak | 35.7 | 1 | 19.9 | 6 caracteres |
| `random_short` | `B_bQ_WG5` | 52 | Fair | 52.4 | 2 | 26.6 | 8 caracteres |
| `random_short` | `!e8THl9k8F` | 59 | Fair | 65.5 | 3 | 33.2 | 10 caracteres |
| `random_short` | `Jelq6_6K2c3H` | 59 | Fair | 78.7 | 4 | 39.9 | 12 caracteres |
| `random_short` | `*LHNy+TBsK4czZ` | 59 | Fair | 91.8 | 4 | 46.5 | 14 caracteres |
| `random` | `Nn#-N2B*MoP73L=6` | 100 | Very Strong | 104.9 | 4 | 53.2 |  |
| `random` | `bcbjktbR2i6fB#B2` | 100 | Very Strong | 104.9 | 4 | 53.2 |  |
| `random` | `Rq$cm&C3SAEzRBUv4mIT` | 100 | Very Strong | 102.8 | 4 | 66.4 |  |
| `random` | `AJd?^G#eKfS_MvfRuqBMGDwM` | 100 | Very Strong | 153.4 | 4 | 79.7 |  |
| `random` | `7z#w&p9C8j7=N$#o_%naAv#z8K^IZceF` | 100 | Very Strong | 209.7 | 4 | 106.3 |  |
| `random` | `yvrzbgmmzdrmgavpnimr` | 94 | Very Strong | 94.0 | 4 | 66.4 | 20 minúsculas |
| `random` | `bvgbccodlkjaluwietoxsrlh` | 100 | Very Strong | 112.8 | 4 | 77.3 | 24 minúsculas |
| `known_gap` | `Manzana_Verde_77` | 52 | Fair | 52.4 | 4 | 45.4 | reconoce las dos palabras; separadores y dígitos se cuentan como aleatorios |
| `known_gap` | `luna cobre tilo musgo` | 88 | Very Strong | 88.4 | 4 | 66.2 | sin diccionario general en español: solo "luna" se reconoce |
| `known_gap` | `Tr0ub4dor&3` | 59 | Fair | 72.1 | 4 | 36.5 | leetspeak de "troubador", una falta de ortografía de "troubadour": el motor no reconoce variantes mal escritas |
