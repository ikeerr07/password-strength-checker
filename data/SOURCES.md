# Fuentes de los diccionarios

Los archivos de esta carpeta contienen una palabra en minúsculas por línea, de la más frecuente a la menos frecuente. La posición de cada palabra es su rango en el modelo de intentos. Se generan con [`scripts/build_dictionaries.py`](../scripts/build_dictionaries.py), que documenta cómo obtener y convertir cada fuente.

Tratamiento común: se pasan a minúsculas, se eliminan espacios, guiones y apóstrofos, se descartan las palabras de menos de 4 caracteres y las que contienen otros símbolos, y se añade una variante sin tildes ni eñes. Se descartan las palabras cuyo rango es mayor que el coste de adivinar sus caracteres por fuerza bruta. Una palabra presente en varias listas se conserva solo en la que tiene mejor rango.

| Archivo | Palabras | Fuente | Licencia |
|---|---:|---|---|
| `passwords.txt` | 22 801 | `passwords.txt` de [zxcvbn](https://github.com/dropbox/zxcvbn), extraído del corpus de 10 millones de contraseñas que Mark Burnett publicó como dominio público | MIT (zxcvbn) |
| `english_words.txt` | 22 542 | `english_wikipedia.txt` de zxcvbn: frecuencia de palabras en la Wikipedia en inglés | MIT (zxcvbn) |
| `us_names.txt` | 3 884 | `male_names.txt` y `female_names.txt` de zxcvbn, del censo de EE. UU. de 1990, intercalados por rango | MIT (zxcvbn); datos del censo de dominio público |
| `us_surnames.txt` | 8 091 | `surnames.txt` de zxcvbn, del censo de EE. UU. de 1990 | MIT (zxcvbn); datos del censo de dominio público |
| `spanish_names.txt` | 8 847 | `nombres_por_edad_media.xlsx` del INE, nombres de hombre y mujer ordenados por frecuencia | CC BY 4.0 |
| `spanish_surnames.txt` | 9 090 | `apellidos_frecuencia.xls` del INE, ordenados por frecuencia como primer apellido | CC BY 4.0 |

No se usa `us_tv_and_film.txt` de zxcvbn porque procede de las listas de frecuencia de Wiktionary, publicadas con licencia CC BY-SA.

## Atribución

**zxcvbn.** Copyright (c) 2012-2016 Dan Wheeler and Dropbox, Inc. Distribuido con licencia MIT:

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

**INE.** Elaboración propia con datos extraídos del sitio web del INE: [www.ine.es](https://www.ine.es). Apellidos y nombres más frecuentes, datos de los Censos de población anuales a 1 de enero de 2025, consultados en diciembre de 2026. Licencia [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.es). El INE no participa en este proyecto ni lo respalda.
