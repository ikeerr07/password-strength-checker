# Privacy policy · Política de privacidad

> **Draft. Borrador.** This policy has not yet been reviewed by a lawyer and must be reviewed and completed before any sale. Fields in [brackets] are placeholders. Esta política aún no la ha revisado un abogado y debe revisarse y completarse antes de cualquier venta. Los campos entre [corchetes] están por rellenar.

[English](#english) · [Español](#español)

## English

Last updated: 15 December 2026. Applies to Password Strength Checker version 0.1.0 and later: the Community and Enterprise command-line tools, the desktop application and the Rust and WebAssembly engine.

### In short

- Passwords are analysed on your device. They are never sent anywhere, stored or written to a report.
- The only data that leaves your device is the optional breach check: five characters of the password's SHA-1 hash, sent to Pwned Passwords only when you ask for it.
- We, the publisher, receive no data from the application: no telemetry, analytics, crash reports, accounts or update checks.

### Who we are

Password Strength Checker is published by [LICENSOR LEGAL NAME], [ADDRESS]. Contact: [PRIVACY CONTACT].

The application processes data on your device under your control. We do not receive, see or store the passwords, personal details or results you handle with it.

### What the application handles on your device

| Data | What happens to it |
|---|---|
| The password you analyse | Analysed in memory and cleared when the analysis ends. It is not stored, logged or sent. |
| Optional personal details (name, birth date, username, email) | Compared with the password in memory only, then cleared. They are never stored or sent. |
| Generated passwords | Created with your operating system's random source and shown only on your device. If you copy one, it goes to your system clipboard, which your operating system manages. |
| Results | Shown on screen. They include the strength, the patterns found and the length of each part of the password, never its characters. |

The application clears the memory it controls. Your terminal, the graphical system, the clipboard and the operating system may keep their own copies; see "Protección en memoria" in the README.

### What leaves your device: the optional breach check

The breach check runs only when you request it: **Analyze and check breaches** in the window, `--check-breaches` in the command-line tools, or `check_breaches` in the engine. When it runs:

- **What is sent:** the first five hexadecimal characters of the password's SHA-1 hash, over HTTPS, to `api.pwnedpasswords.com`. The request asks for a padded response (`Add-Padding: true`) and identifies the application as `password-strength-checker/VERSION` in its `User-Agent`.
- **What is not sent:** the password, the rest of the hash, personal details and results. The rest of the hash is compared on your device.
- **Who receives it:** Pwned Passwords, part of Have I Been Pwned, operated by Superlative Enterprises Pty Ltd in Queensland, Australia. As with any web request, the service and its network provider, Cloudflare, see your IP address. Their [privacy policy](https://haveibeenpwned.com/Privacy) says their web server logs may include the user agent and the IP address and are kept for up to 31 days.
- **Transfer outside the EEA:** the request goes from your device to a service based in Australia. It happens only when you request the check. Without it, nothing leaves your device.

Five characters of a hash are shared by hundreds of passwords, so the service cannot tell which password you checked.

### Files

The application reads only the files you open, such as a security policy, and writes only the reports you export, to the location you choose (Enterprise edition). Reports contain no password, hash, hash fragment or personal details. The application keeps no settings, history or other files.

In continuous integration, the Enterprise `audit` command reads the password from standard input and writes its report to standard output or to the file you choose. Where your pipeline stores that output is up to you.

### Websites that use the WebAssembly engine

The engine runs in the visitor's browser and sends nothing by itself. A website that includes it is responsible for what it does with passwords and must provide its own privacy policy.

### Legal basis and your rights

The application does not send us any personal data, so we have none to give you access to, correct or delete. The breach check sends data to Pwned Passwords only at your explicit request; to exercise your rights over their logs, contact them as described in their privacy policy.

If you believe your data has been mishandled, you can contact us at [PRIVACY CONTACT] or lodge a complaint with your data protection authority; in Spain, the Agencia Española de Protección de Datos (aepd.es).

[Lawyer to confirm the role of the publisher, the legal basis for the breach check and the wording on international transfers.]

### Changes

If a new version changes what the application sends or stores, this policy will be updated before that version is released, and the change will be listed in the repository history.

## Español

Última actualización: 15 de diciembre de 2026. Se aplica a Password Strength Checker 0.1.0 y versiones posteriores: las herramientas de terminal Community y Enterprise, la aplicación de escritorio y el motor para Rust y WebAssembly.

### En resumen

- Las contraseñas se analizan en tu equipo. Nunca se envían, se guardan ni se escriben en un informe.
- Lo único que sale de tu equipo es la consulta opcional de filtraciones: cinco caracteres del hash SHA-1 de la contraseña, enviados a Pwned Passwords solo cuando la pides.
- Nosotros, como editores, no recibimos ningún dato de la aplicación: no hay telemetría, analítica, informes de errores, cuentas ni comprobación de actualizaciones.

### Quiénes somos

Password Strength Checker lo publica [NOMBRE LEGAL DEL TITULAR], [DIRECCIÓN]. Contacto: [CONTACTO DE PRIVACIDAD].

La aplicación trata los datos en tu equipo y bajo tu control. No recibimos, vemos ni guardamos las contraseñas, los datos personales ni los resultados que manejas con ella.

### Qué trata la aplicación en tu equipo

| Dato | Qué ocurre con él |
|---|---|
| La contraseña que analizas | Se analiza en memoria y se borra al terminar el análisis. No se guarda, no se registra y no se envía. |
| Datos personales opcionales (nombre, fecha de nacimiento, usuario, correo) | Solo se comparan con la contraseña en memoria y después se borran. Nunca se guardan ni se envían. |
| Contraseñas generadas | Se crean con la fuente aleatoria del sistema operativo y solo se muestran en tu equipo. Si copias una, pasa al portapapeles, que gestiona tu sistema operativo. |
| Resultados | Se muestran en pantalla. Incluyen la fortaleza, los patrones encontrados y la longitud de cada parte de la contraseña, nunca sus caracteres. |

La aplicación borra la memoria que controla. La terminal, el sistema gráfico, el portapapeles y el sistema operativo pueden conservar sus propias copias; consulta «Protección en memoria» en el README.

### Qué sale de tu equipo: la consulta opcional de filtraciones

La consulta solo se hace cuando la pides: **Analyze and check breaches** en la ventana, `--check-breaches` en las herramientas de terminal o `check_breaches` en el motor. Cuando se hace:

- **Qué se envía:** los cinco primeros caracteres hexadecimales del hash SHA-1 de la contraseña, por HTTPS, a `api.pwnedpasswords.com`. La petición pide una respuesta con relleno (`Add-Padding: true`) e identifica la aplicación como `password-strength-checker/VERSIÓN` en su `User-Agent`.
- **Qué no se envía:** la contraseña, el resto del hash, los datos personales ni los resultados. El resto del hash se compara en tu equipo.
- **Quién lo recibe:** Pwned Passwords, parte de Have I Been Pwned, que gestiona Superlative Enterprises Pty Ltd en Queensland (Australia). Como en cualquier petición web, el servicio y su proveedor de red, Cloudflare, ven tu dirección IP. Su [política de privacidad](https://haveibeenpwned.com/Privacy) indica que sus registros del servidor web pueden incluir el agente de usuario y la dirección IP y se conservan hasta 31 días.
- **Transferencia fuera del EEE:** la petición va de tu equipo a un servicio con sede en Australia. Solo ocurre cuando pides la consulta. Sin ella, nada sale de tu equipo.

Cinco caracteres de un hash los comparten cientos de contraseñas, así que el servicio no puede saber qué contraseña has consultado.

### Archivos

La aplicación solo lee los archivos que abres, como una política de seguridad, y solo escribe los informes que exportas, en el lugar que eliges (edición Enterprise). Los informes no contienen la contraseña, su hash, fragmentos del hash ni datos personales. La aplicación no guarda configuración, historial ni otros archivos.

En integración continua, la orden `audit` de la edición Enterprise lee la contraseña de la entrada estándar y escribe su informe en la salida estándar o en el archivo que elijas. Dónde guarda tu sistema de integración esa salida depende de ti.

### Sitios web que usan el motor WebAssembly

El motor se ejecuta en el navegador del visitante y no envía nada por sí mismo. El sitio web que lo incluye es responsable de lo que haga con las contraseñas y debe ofrecer su propia política de privacidad.

### Base legal y tus derechos

La aplicación no nos envía ningún dato personal, así que no tenemos datos tuyos a los que darte acceso, que rectificar o que suprimir. La consulta de filtraciones envía datos a Pwned Passwords solo cuando lo pides expresamente; para ejercer tus derechos sobre sus registros, contacta con ellos como indica su política de privacidad.

Si crees que tus datos se han tratado de forma indebida, puedes escribirnos a [CONTACTO DE PRIVACIDAD] o presentar una reclamación ante tu autoridad de protección de datos; en España, la Agencia Española de Protección de Datos (aepd.es).

[El abogado debe confirmar el papel del editor, la base legal de la consulta de filtraciones y la redacción sobre transferencias internacionales.]

### Cambios

Si una versión nueva cambia lo que la aplicación envía o guarda, esta política se actualizará antes de publicarla, y el cambio quedará en el historial del repositorio.
