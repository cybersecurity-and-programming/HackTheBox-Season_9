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

