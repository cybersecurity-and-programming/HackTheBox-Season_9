<p align="center">
<img src="assets/inicio.png" width="1000">
</p>

La presente evaluación de seguridad ofensiva permitió identificar y explotar una concatenación de deficiencias en
los   mecanismos   de   autorización,   la   gestión   de   información   sensible   y   la   delegación   de   privilegios   de   la
infraestructura examinada, cuya explotación sucesiva posibilitó el compromiso integral del sistema y la obtención
de capacidades de ejecución con privilegios de superusuario.

El   vector   inicial   de   compromiso   se   localizó   en   una   instancia   de  Camaleon   CMS   2.9.0,   afectada   por   la
vulnerabilidad  CVE-2025-2304,   asociada   a   un   tratamiento   insuficientemente   restrictivo   de   los   atributos
modificables   mediante   la   funcionalidad   de   actualización   de   contraseñas.   La   explotación   de   esta   condición
permitió   eludir   las   restricciones   inherentes   a   una   cuenta   de   privilegios   reducidos   y   adquirir   atribuciones
administrativas   sobre   el   gestor   de   contenidos.   El   acceso   resultante   posibilitó   examinar   parámetros   de
configuración sensibles y recuperar credenciales asociadas a una infraestructura de almacenamiento de objetos
basada en MinIO.

La utilización de dichas credenciales permitió acceder a un repositorio de almacenamiento interno que contenía
material   criptográfico  destinado  a  la   autenticación   SSH.  Aunque  la   clave  privada   identificada  se   encontraba
protegida mediante una frase de contraseña, su recuperación a través de un procedimiento de comprobación fuera
de línea permitió utilizarla para establecer una sesión autenticada en el sistema bajo una identidad de usuario
válida.

Finalmente, el análisis de los privilegios delegados a dicha identidad reveló una configuración permisiva de sudo
que autorizaba la ejecución de Facter con privilegios de superusuario. El aprovechamiento de su mecanismo de
carga  de   componentes  Ruby  personalizados   permitió  ejecutar  código  bajo   el  contexto   de  seguridad  de  root,
consumando la escalada local de privilegios y acreditando el compromiso del sistema operativo.

Los resultados obtenidos evidencian que la exposición de información sensible, las deficiencias en la segregación
de   privilegios   y   la   ausencia   de   restricciones   suficientemente   granulares   sobre   determinadas   funcionalidades
administrativas pueden constituir una cadena de ataque de elevada criticidad. La correlación de estos hallazgos
pone   de   manifiesto   la   necesidad   de   reforzar   los   controles   de   autorización   de   las   aplicaciones,   proteger
adecuadamente los secretos de autenticación y revisar las políticas de ejecución privilegiada, con el propósito de
reducir las posibilidades de  propagación de un compromiso inicial hacia componentes de mayor  sensibilidad
dentro de la infraestructura.

<p align="center"><strong><u>Enumeration</u></strong></p>

La fase inicial de reconocimiento de la infraestructura se orientó a verificar la accesibilidad del sistema objetivo y
caracterizar su superficie de exposición mediante la identificación de los servicios de red disponibles. Para ello, se
estableció como dirección de referencia 10.129.244.96, correspondiente al activo objeto de evaluación.

En   primera   instancia,   se   efectuó   una   comprobación   preliminar   de   conectividad   mediante   el   envío   de   cinco
solicitudes ICMP de tipo  Echo Request  hacia la dirección IP identificada. Esta operación tenía como finalidad
determinar si el sistema respondía a los mecanismos convencionales de diagnóstico de conectividad a nivel de red,
proporcionando una primera aproximación a su accesibilidad desde el entorno de análisis. Conviene precisar que
la ausencia de  respuestas ICMP no constituye, por  sí  misma, una  evidencia concluyente de indisponibilidad,
puesto que este tráfico puede encontrarse restringido mediante políticas de filtrado o mecanismos de protección
perimetral.

<img src="assets/0.png">

Posteriormente, se procedió a realizar una exploración exhaustiva de los puertos TCP mediante Nmap, utilizando
la siguiente configuración:

La opción -p- permitió extender la exploración a la totalidad del espacio de puertos TCP, comprendido entre el 1 y
el   65535,   evitando   las   limitaciones   inherentes   a   los   análisis   restringidos   a   los   puertos   más   habituales.   Esta
aproximación   resultaba   especialmente   pertinente   para   identificar   servicios   desplegados   sobre   puertos   no
convencionales que pudieran pasar inadvertidos durante una enumeración preliminar.

Mediante el parámetro -sS, se seleccionó una modalidad de exploración basada en el envío de segmentos TCP con
el indicador SYN activado, conocida como  TCP SYN Scan  o exploración de conexión semiabierta (half-open
scanning). Su funcionamiento se fundamenta en el análisis de las respuestas generadas por el sistema remoto
durante la fase inicial del establecimiento de una conexión TCP. La recepción de un segmento SYN/ACK permite
inferir que el puerto examinado se encuentra abierto, mientras que una respuesta RST indica, generalmente, que
permanece cerrado.

Por su parte, la ausencia de respuesta tras los intentos correspondientes, o la recepción de determinados mensajes
ICMP de inaccesibilidad, puede motivar su clasificación como filtrado. Esta técnica permite determinar el estado
de los puertos sin completar necesariamente el establecimiento de la conexión TCP, aunque ello no implica que el
tráfico generado resulte indetectable para los mecanismos de monitorización de red.

La incorporación de -sC habilitó la ejecución del conjunto predeterminado de scripts del Nmap Scripting Engine
(NSE), equivalente a la especificación --script=default. Esta funcionalidad permitió complementar la enumeración
convencional   mediante   comprobaciones   orientadas   a   obtener   información   adicional   sobre   los   servicios
identificados, sus configuraciones y determinadas características de seguridad. No obstante, debe considerarse que
algunos   scripts   incluidos   en   esta   categoría   pueden   generar   interacciones   susceptibles   de   ser   registradas   o
identificadas por los sistemas de supervisión y detección de intrusiones.

De manera complementaria, el modificador -sV activó los mecanismos de identificación de servicios y detección
de  versiones,  mediante  el  envío  de sondas  específicas y  el  análisis de las  respuestas  proporcionadas  por los
procesos que  atienden las  conexiones.  Esta  información resulta particularmente  relevante para caracterizar la
tecnología   expuesta   y   orientar   posteriores   investigaciones   sobre   vulnerabilidades   conocidas,   configuraciones
inseguras o funcionalidades potencialmente aprovechables durante la evaluación.

Con objeto  de  establecer un umbral  mínimo de emisión de  paquetes  durante la exploración, se incorporó el
parámetro --min-rate 5000, que solicita a Nmap mantener una cadencia de envío no inferior a 5000 paquetes por
segundo. Esta configuración permite incrementar la intensidad del sondeo, aunque puede introducir pérdidas de
precisión   en   determinados   escenarios   caracterizados   por   limitaciones   de   ancho   de  banda,   latencia   elevada   o
mecanismos de control de tráfico. En consecuencia, su utilización debe interpretarse como una decisión orientada
a acelerar la enumeración, no como una garantía de exhaustividad absoluta de los resultados.

Asimismo, se empleó la opción -vvv para incrementar el nivel de verbosidad de la herramienta, facilitando la
observación de información adicional durante el desarrollo de la exploración. Por su parte, el modificador -Pn
permitió omitir la fase convencional de descubrimiento de hosts y proceder directamente al análisis de los puertos
especificados, considerando el sistema objetivo como potencialmente accesible con independencia de su respuesta
a las sondas preliminares de disponibilidad.

Finalmente, mediante la opción -oN scanner_facts, se estableció la persistencia de los resultados en un archivo de
salida  con   formato convencional  de Nmap,  permitiendo conservar las  evidencias  obtenidas  para su posterior
revisión, correlación y documentación.

La   combinación   de   estas   técnicas   proporcionó   una   metodología   de   enumeración   orientada   a   obtener   una
caracterización amplia de la superficie de exposición TCP del sistema, integrando el descubrimiento de puertos, la
identificación de servicios, el reconocimiento de versiones y la ejecución de comprobaciones adicionales mediante
NSE. Los resultados de esta fase constituyeron la base técnica para orientar las posteriores actividades de análisis
de la aplicación web y de los servicios complementarios identificados.

```text
# Nmap 7.991 scan initiated Thu Dec 31 17:53:34 2026 as: /usr/lib/nmap/nmap -p- -sS -sCV --min-rate 5000 -vvv -n -Pn -oN nmap/scanner_facts 10.129.244.96
Nmap scan report for 10.129.244.96
Host is up, received user-set (0.048s latency).
Scanned at 2026-12-31 17:53:34 CET for 44s
Not shown: 65532 closed tcp ports (reset)
PORT      STATE SERVICE REASON         VERSION
22/tcp    open  ssh     syn-ack ttl 63 OpenSSH 9.9p1 Ubuntu 3ubuntu3.2 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   256 4d:d7:b2:8c:d4:df:57:9c:a4:2f:df:c6:e3:01:29:89 (ECDSA)
| ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNYjzL0v+zbXt5Zvuhd63ZMVGK/8TRBsYpIitcmtFPexgvOxbFiv6VCm9ZzRBGKf0uoNaj69WYzveCNEWxdQUww=
|   256 a3:ad:6b:2f:4a:bf:6f:48:ac:81:b9:45:3f:de:fb:87 (ED25519)
|_ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPCNb2NXAGnDBofpLTCGLMyF/N6Xe5LIri/onyTBifIK
80/tcp    open  http    syn-ack ttl 63 nginx 1.26.3 (Ubuntu)
| http-methods: 
|_  Supported Methods: GET HEAD POST OPTIONS
|_http-title: Did not follow redirect to http://facts.htb/
|_http-server-header: nginx/1.26.3 (Ubuntu)
54321/tcp open  http    syn-ack ttl 62 Golang net/http server
| http-methods: 
|_  Supported Methods: GET OPTIONS
| fingerprint-strings: 
|   FourOhFourRequest: 
|     HTTP/1.0 400 Bad Request
|     Accept-Ranges: bytes
|     Content-Length: 303
|     Content-Type: application/xml
|     Server: MinIO
|     Strict-Transport-Security: max-age=31536000; includeSubDomains
|     Vary: Origin
|     X-Amz-Id-2: dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8
|     X-Amz-Request-Id: 18F664E86FA1A548
|     X-Content-Type-Options: nosniff
|     X-Xss-Protection: 1; mode=block
|     Date: Thu, 31 Dec 2026 16:54:10 GMT
|     <?xml version="1.0" encoding="UTF-8"?>
|     <Error><Code>InvalidRequest</Code><Message>Invalid Request (invalid argument)</Message><Resource>/nice ports,/Trinity.txt.bak</Resource><RequestId>18F664E86FA1A548</RequestId><HostId>dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8</HostId></Error>
|   GenericLines, Help, RTSPRequest, SSLSessionReq: 
|     HTTP/1.1 400 Bad Request
|     Content-Type: text/plain; charset=utf-8
|     Connection: close
|     Request
|   GetRequest: 
|     HTTP/1.0 400 Bad Request
|     Accept-Ranges: bytes
|     Content-Length: 276
|     Content-Type: application/xml
|     Server: MinIO
|     Strict-Transport-Security: max-age=31536000; includeSubDomains
|     Vary: Origin
|     X-Amz-Id-2: dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8
|     X-Amz-Request-Id: 18F664E4C6309772
|     X-Content-Type-Options: nosniff
|     X-Xss-Protection: 1; mode=block
|     Date: Thu, 31 Dec 2026 16:53:54 GMT
|     <?xml version="1.0" encoding="UTF-8"?>
|     <Error><Code>InvalidRequest</Code><Message>Invalid Request (invalid argument)</Message><Resource>/</Resource><RequestId>18F664E4C6309772</RequestId><HostId>dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8</HostId></Error>
|   HTTPOptions: 
|     HTTP/1.0 200 OK
|     Vary: Origin
|     Date: Thu, 31 Dec 2026 16:53:55 GMT
|_    Content-Length: 0
|_http-server-header: MinIO
|_http-title: Did not follow redirect to http://10.129.244.96:9001
1 service unrecognized despite returning data. If you know the service/version, please submit the following fingerprint at https://nmap.org/cgi-bin/submit.cgi?new-service :
SF-Port54321-TCP:V=7.991%I=7%D=12/31%Time=6B3688A2%P=x86_64-pc-linux-gnu%r
SF:(GenericLines,67,"HTTP/1\.1\x20400\x20Bad\x20Request\r\nContent-Type:\x
SF:20text/plain;\x20charset=utf-8\r\nConnection:\x20close\r\n\r\n400\x20Ba
SF:d\x20Request")%r(GetRequest,2B0,"HTTP/1\.0\x20400\x20Bad\x20Request\r\n
SF:Accept-Ranges:\x20bytes\r\nContent-Length:\x20276\r\nContent-Type:\x20a
SF:pplication/xml\r\nServer:\x20MinIO\r\nStrict-Transport-Security:\x20max
SF:-age=31536000;\x20includeSubDomains\r\nVary:\x20Origin\r\nX-Amz-Id-2:\x
SF:20dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8\r\nX
SF:-Amz-Request-Id:\x2018F664E4C6309772\r\nX-Content-Type-Options:\x20nosn
SF:iff\r\nX-Xss-Protection:\x201;\x20mode=block\r\nDate:\x20Thu,\x2031\x20
SF:Dec\x202026\x2016:53:54\x20GMT\r\n\r\n<\?xml\x20version=\"1\.0\"\x20enc
SF:oding=\"UTF-8\"\?>\n<Error><Code>InvalidRequest</Code><Message>Invalid\
SF:x20Request\x20\(invalid\x20argument\)</Message><Resource>/</Resource><R
SF:equestId>18F664E4C6309772</RequestId><HostId>dd9025bab4ad464b049177c95e
SF:b6ebf374d3b3fd1af9251148b658df7ac2e3e8</HostId></Error>")%r(HTTPOptions
SF:,59,"HTTP/1\.0\x20200\x20OK\r\nVary:\x20Origin\r\nDate:\x20Thu,\x2031\x
SF:20Dec\x202026\x2016:53:55\x20GMT\r\nContent-Length:\x200\r\n\r\n")%r(RT
SF:SPRequest,67,"HTTP/1\.1\x20400\x20Bad\x20Request\r\nContent-Type:\x20te
SF:xt/plain;\x20charset=utf-8\r\nConnection:\x20close\r\n\r\n400\x20Bad\x2
SF:0Request")%r(Help,67,"HTTP/1\.1\x20400\x20Bad\x20Request\r\nContent-Typ
SF:e:\x20text/plain;\x20charset=utf-8\r\nConnection:\x20close\r\n\r\n400\x
SF:20Bad\x20Request")%r(SSLSessionReq,67,"HTTP/1\.1\x20400\x20Bad\x20Reque
SF:st\r\nContent-Type:\x20text/plain;\x20charset=utf-8\r\nConnection:\x20c
SF:lose\r\n\r\n400\x20Bad\x20Request")%r(FourOhFourRequest,2CB,"HTTP/1\.0\
SF:x20400\x20Bad\x20Request\r\nAccept-Ranges:\x20bytes\r\nContent-Length:\
SF:x20303\r\nContent-Type:\x20application/xml\r\nServer:\x20MinIO\r\nStric
SF:t-Transport-Security:\x20max-age=31536000;\x20includeSubDomains\r\nVary
SF::\x20Origin\r\nX-Amz-Id-2:\x20dd9025bab4ad464b049177c95eb6ebf374d3b3fd1
SF:af9251148b658df7ac2e3e8\r\nX-Amz-Request-Id:\x2018F664E86FA1A548\r\nX-C
SF:ontent-Type-Options:\x20nosniff\r\nX-Xss-Protection:\x201;\x20mode=bloc
SF:k\r\nDate:\x20Thu,\x2031\x20Dec\x202026\x2016:54:10\x20GMT\r\n\r\n<\?xm
SF:l\x20version=\"1\.0\"\x20encoding=\"UTF-8\"\?>\n<Error><Code>InvalidReq
SF:uest</Code><Message>Invalid\x20Request\x20\(invalid\x20argument\)</Mess
SF:age><Resource>/nice\x20ports,/Trinity\.txt\.bak</Resource><RequestId>18
SF:F664E86FA1A548</RequestId><HostId>dd9025bab4ad464b049177c95eb6ebf374d3b
SF:3fd1af9251148b658df7ac2e3e8</HostId></Error>");
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

Read data files from: /usr/share/nmap
Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
# Nmap done at Thu Dec 31 17:54:18 2026 -- 1 IP address (1 host up) scanned in 43.69 seconds
```

La fase preliminar de reconocimiento de la infraestructura se inició mediante una exploración de los servicios de
red accesibles, empleando Nmap para identificar los puertos expuestos y caracterizar las tecnologías subyacentes.
Los resultados evidenciaron la disponibilidad del servicio SSH a través del puerto TCP/22, un servidor web nginx
operando sobre TCP/80 y un tercer servicio alojado en el puerto no convencional TCP/54321, cuya identificación
permitió determinar que correspondía a  MinIO, una plataforma de almacenamiento de objetos que implementa
una interfaz compatible con la API de Amazon Simple Storage Service (S3).

<p align="center"><strong><u>HTTP</u></strong></p>

El acceso inicial al servicio HTTP expuesto en el puerto TCP/80 desencadenó una redirección hacia el dominio
facts.htb, circunstancia que puso de manifiesto la utilización de un nombre de dominio específico para el acceso a
la aplicación web. Con objeto de garantizar su correcta resolución en el entorno de análisis, se incorporó una
entrada estática en el archivo /etc/hosts, estableciendo la correspondencia entre dicho identificador y la dirección
IP del sistema examinado. Esta modificación permitió acceder al recurso mediante su denominación de dominio y
proseguir con la inspección de la aplicación.

<img src="assets/1.png">

Una   vez   establecida   la   conectividad,   se   constató   que   el   servicio   web  alojaba   una   plataforma   dedicada  a   la
presentación de curiosidades y datos de carácter divulgativo.

<img src="assets/2.png">

El examen del código fuente HTML permitió identificar referencias recurrentes al tema camaleon_first en las
rutas de los recursos estáticos, así como la utilización del directorio /randomfacts/ para servir los archivos de
imagen asociados al contenido publicado.

<img src="assets/3.png">

Con la finalidad de determinar si dicho directorio permitía la enumeración de sus elementos, se efectuó una
solicitud HTTP directa sobre la ruta identificada. El servidor respondió con el código de estado 403 Forbidden, lo
que confirmó que el listado de directorios no se encontraba accesible mediante esta vía.

<img src="assets/4.png">

La   investigación   de   las   referencias   asociadas   al   tema   camaleon_first   permitió   vincular   la   aplicación   con
Camaleon   CMS,   un  sistema  de   gestión   de   contenidos   desarrollado  sobre   el   framework   Ruby   on  Rails.   La
posterior identificación de la ruta /admin, correspondiente a su interfaz de administración, posibilitó localizar el
formulario de autenticación del gestor.

<img src="assets/5.png">

Durante esta inspección se constató, asimismo, que la funcionalidad de registro de usuarios permanecía habilitada,
circunstancia   que   ofrecía   la   posibilidad   de   obtener   una   identidad   autenticada   sin   disponer   previamente   de
credenciales legítimas.

<img src="assets/6.png">

En consecuencia, se procedió al registro de una nueva cuenta y a su posterior autenticación. El acceso al panel de
administración confirmó que la identidad recién creada disponía de una sesión válida dentro del CMS, aunque sus
atribuciones estaban restringidas por un perfil de privilegios reducidos, sin capacidad efectiva para administrar los
componentes principales de la plataforma. La inspección de la interfaz permitió identificar, además, la versión
2.9.0 de Camaleon CMS, indicada en el extremo inferior derecho del panel administrativo.

<img src="assets/7.png">

El examen de las propiedades de la cuenta reveló que el usuario tenía asignado el rol client y que la aplicación
ofrecía   una   funcionalidad   para   modificar   su   propia   contraseña.   Esta   última   característica   adquirió   especial
relevancia   durante  la  investigación  de  vulnerabilidades  conocidas  que   afectaban  a   la   versión  identificada,  al
localizarse   la   referencia  CVE-2025-2304,   correspondiente   a   una   vulnerabilidad   de   escalada   de   privilegios
originada   por   una   asignación   masiva   de   atributos   (mass   assignment)   en   el   mecanismo   de   actualización   de
contraseñas.

<img src="assets/8.png">

El   análisis   técnico   publicado   por  Tenable  permitió   identificar   el   método   del   controlador   responsable   del
tratamiento de las solicitudes de modificación de credenciales y examinar las condiciones que posibilitaban la
explotación. La causa fundamental residía en la utilización del método permit! de Ruby on Rails, cuya invocación
autoriza indiscriminadamente los parámetros recibidos en la solicitud.

Esta implementación introducía una deficiencia en la delimitación de los atributos susceptibles de modificación, al
permitir que determinados campos controlados por el cliente fueran incorporados a la operación de actualización
del modelo de usuario sin una restricción suficientemente granular.

<img src="assets/9.png">

La trascendencia de esta circunstancia radicaba en que el modelo User contemplaba el atributo role, responsable
de representar el nivel de privilegios asociado a cada identidad. Al no existir una separación efectiva entre los
parámetros legítimamente modificables mediante el formulario de cambio de contraseña y aquellos vinculados a
la autorización, resultaba posible introducir un atributo adicional en la solicitud y alterar el rol asignado a la
cuenta autenticada.

<img src="assets/10.png">

Para verificar esta hipótesis, se empleó Burp Suite con objeto de interceptar la petición HTTP generada durante el
procedimiento de modificación de contraseña. Sobre el cuerpo de la solicitud se incorporó el parámetro adicional
password[role]=admin, aprovechando la interpretación de parámetros anidados característica de Ruby on Rails
para introducir una asignación explícita del rol administrativo. La petición modificada fue posteriormente remitida
al servidor, permitiendo evaluar si el mecanismo vulnerable aceptaba la actualización de un atributo ajeno a la
finalidad funcional del formulario.

<img src="assets/11.png">

Tras completar la operación, se procedió al cierre de la sesión y a una nueva autenticación con la identidad
afectada.   La   inspección   del   panel   administrativo   confirmó   que   la   cuenta   había   adquirido  privilegios   de
administrador, acreditando la explotación satisfactoria de la vulnerabilidad y la consiguiente transgresión de los
controles de autorización establecidos por la aplicación.

<img src="assets/12.png">

El hallazgo evidenció una insuficiente segregación entre los atributos de identidad y los parámetros modificables
por usuarios  de escasa confianza. La ausencia de una política restrictiva de asignación de atributos permitió
transformar una funcionalidad ordinaria de gestión de credenciales en un mecanismo de elevación de privilegios,
comprometiendo la integridad del modelo de control de acceso del gestor de contenidos.

Una vez obtenidas atribuciones administrativas, se amplió la enumeración funcional del CMS con el propósito de
identificar mecanismos que pudieran facilitar una progresión adicional del compromiso. A diferencia de otras
plataformas de gestión de contenidos, la interfaz examinada no ofrecía una vía evidente para ejecutar código
arbitrario   mediante   la   modificación   directa   de   plantillas   o   la   incorporación   de   extensiones   ejecutables.   Por
consiguiente,   la   investigación   se   orientó   hacia   los   parámetros   de   configuración   y   las   integraciones   externas
disponibles desde el panel administrativo.

<img src="assets/13.png">

Esta inspección permitió determinar que la aplicación utilizaba un bucket de almacenamiento compatible con
Amazon S3  para gestionar los archivos cargados a través del gestor de contenidos. Especialmente significativo
resultó   comprobar   que   la   configuración   exponía   directamente   las  credenciales   de   acceso   al   servicio   de
almacenamiento, información sensible que podía ser consultada desde la interfaz administrativa comprometida.

Adicionalmente,   los   parámetros   examinados   corroboraron   la   utilización   de  MinIO  como   infraestructura   de
almacenamiento de objetos, estableciendo una correspondencia directa con el servicio previamente identificado en
el puerto TCP/54321 durante la exploración inicial.

<p align="center"><strong><u>Foothold</u></strong></p>

Una   vez   identificadas   las   credenciales   de   acceso   al   servicio   de   almacenamiento   de   objetos   expuestas   en   la
configuración administrativa de Camaleon CMS, se procedió a su extracción y posterior incorporación a un perfil
específico de AWS CLI, denominado facts. Esta configuración permitió disponer de un contexto de autenticación
independiente para interactuar con la infraestructura de almacenamiento compatible con la API de Amazon S3,
utilizando las credenciales previamente obtenidas.


<img src="assets/14.png">

Los resultados de la exploración inicial mediante Nmap habían permitido identificar una instancia de  MinIO
accesible a través del puerto TCP/54321. En consecuencia, se estableció  http://facts.htb:54321  como punto de
conexión  (endpoint)  para  las   operaciones  de   enumeración,  con  el  propósito  de  determinar  el  alcance   de  los
permisos asociados a las credenciales comprometidas y examinar los recursos de almacenamiento disponibles.

<img src="assets/15.png">

La primera operación consistió en solicitar la enumeración de los buckets accesibles mediante dichas credenciales.
La   respuesta   del   servicio   reveló   la   existencia   de   dos   repositorios   diferenciados:   randomfacts,   asociado   al
almacenamiento  de  los  recursos  utilizados  por la aplicación web, e internal, cuya denominación sugería  una
finalidad   vinculada   al   almacenamiento   de   información   de   carácter   interno.   La   presencia   de   este   segundo
repositorio amplió significativamente el interés de la investigación, al evidenciar que las credenciales expuestas
permitían acceder a recursos adicionales a los empleados directamente por la funcionalidad pública del sitio web.

<img src="assets/16.png">

Se   procedió,   por   tanto,   a   examinar   el   contenido   del   bucket   internal,   cuya   estructura   de   objetos   reproducía
aparentemente   la   organización   de   un   directorio   personal   de   usuario   en   un   sistema   de   tipo   Unix.   Entre   los
elementos  identificados  destacaba la  presencia  de  una  ruta  .ssh, convencionalmente  utilizada  para  almacenar
archivos  relacionados  con  la   autenticación  y configuración del  servicio  Secure  Shell.  La  enumeración  de  su
contenido permitió localizar una clave privada SSH, cuya disponibilidad en un repositorio accesible mediante las
credenciales comprometidas constituía una exposición de material criptográfico de especial sensibilidad.

<img src="assets/17.png">

Ante la relevancia del hallazgo, se procedió a descargar la clave privada al entorno local de análisis para examinar
sus características y determinar su posible  utilidad como mecanismo de autenticación frente al servicio SSH
previamente identificado.

En esta fase, aunque se disponía del archivo correspondiente a la clave privada, todavía no se había establecido de
manera concluyente la identidad del usuario al que estaba asociada. Una aproximación habitual para examinar este
tipo de material consiste en utilizar ssh-keygen -y, funcionalidad que permite derivar la representación pública de
una   clave   privada   SSH.   No   obstante,   el   archivo  recuperado   se   encontraba   protegido   mediante   una   frase   de
contraseña (passphrase), por lo que la herramienta solicitaba dicho secreto antes de permitir el procesamiento del
material criptográfico.

<img src="assets/18.png">

Esta protección impedía utilizar directamente la clave privada sin conocer previamente la frase de contraseña
correspondiente. Con objeto de evaluar la resistencia de dicho mecanismo, se recurrió a un procedimiento de
recuperación de credenciales fuera de línea. Inicialmente, se empleó  ssh2john  para transformar el archivo de
clave privada cifrada en una representación susceptible de ser procesada por herramientas especializadas en la
comprobación de contraseñas.

<img src="assets/19.png">

Posteriormente,   se   utilizó  Hashcat  para   efectuar   un   ataque   de   recuperación   sobre   el   material   derivado,   sin
necesidad de establecer nuevas interacciones con el servicio SSH remoto.

```text
┌──(usuario㉿kali)-[~/HTB/Facts/content]
└─$ hashcat -a 0 hash /usr/share/wordlists/rockyou.txt --user
hashcat (v8.0.0) starting in autodetect mode

OpenCL API (OpenCL 3.0 PoCL 7.1+debian  Linux, None+Asserts, RELOC, SPIR-V, LLVM 21.1.8, SLEEF, DISTRO, POCL_DEBUG) - Platform #1 [The pocl project]
====================================================================================================================================================

OpenCL API (OpenCL 3.0 LINUX) - Platform #2 [Intel(R) Corporation]
==================================================================

Hash-mode was not specified with -m. Attempting to auto-detect hash mode.
The following mode was auto-detected as the only one matching your input hash:

36800 | OpenSSH Private Keys (bcrypt-pbkdf) | Private Key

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
* Speed.....: 6707 MiB/s
* Runtime...: 0.02s

Hashes: 1 digests; 1 unique digests, 1 unique salts
Bitmaps: 15 bits, 32768 entries, 0x00007fff mask, 131072 bytes
Rules: 1

Optimizers applied:
* Zero-Byte
* Single-Hash
* Single-Salt

Watchdog: Hardware monitoring interface not found on your system.
Watchdog: Temperature abort trigger disabled.

Host memory allocated for this attack: 514 MB (8027 MB free)

$sshng$6$16$7f8f69e4be76df6a6cb5468cf7cba7ca$290$6f70656e7373682d6b65792d7631000000000a6165733235362d6374720000000662637279707400000018000000107f8f69e4be76df6a6cb5468cf7cba7ca0000001800000001000000330000000b7373682d6564323535313900000020eaff855a73ab7a36feda05bb283dd9d578641cd2b7952eca08d96e846e9054ab000000a0185a0de3d74fc92c2c91a418c2783daeb69d7bcbd4bbf84482d5749f030f54dcb874e2bc45cffab1b945432df89a33b55008fbb77ba9524a26aa946100c27b1e0fbf833afec914c69d980fed0b7d48e55bd2a4b42f7c26675b604b2dc642eb2573890df6a4099a9223069a8c54af35f9c933063e3a0252fa734ee0fe3895f25e0d7cd4b434957127ccbd60398ca24a4e9f1ca8635236610e9e66492da85fed72$24$130:dragonballz
                                                                                      
Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 36800 (OpenSSH Private Keys (bcrypt-pbkdf))
Hash.Target......: $sshng$6$16$7f8f69e4be76df6a6cb5468cf7cba7ca$290$6f...24$130
Time.Started.....: Wed Dec 30 18:53:20 2026 (1 min, 30 secs)
Time.Estimated...: Wed Dec 30 18:54:50 2026 (0 secs)
Kernel.Feature...: Pure Kernel (password length 0-256 bytes)
Guess.Base.......: Feed (/usr/share/wordlists/rockyou.txt)
Guess.Queue......: 1/1 (100.00%)
Speed.#02........:       35 H/s (88.31ms) @ Accel:4 Loops:5 Thr:1 Vec:8
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
Progress.........: 3200/14344392 (0.02%)
Rejected.........: 0/3200 (0.00%)
Restore.Point....: 3184/14344392 (0.02%), Iterations:24
Restore.Sub......: #02:0/20
Candidate.Engine.: Host Generator + PCIe
Candidates.#02...: fireman -> imissu

Started: Wed Dec 30 18:53:12 2026
Stopped: Wed Dec 30 18:54:50 2026
```

El procedimiento permitió recuperar satisfactoriamente la frase de contraseña, poniendo de manifiesto que la
protección criptográfica de la clave podía ser superada mediante un ataque de comprobación de candidatos fuera
de línea. Este resultado adquirió especial trascendencia al convertir un archivo inicialmente inutilizable para la
autenticación en material susceptible de ser empleado para establecer una sesión SSH.

Una vez recuperada la frase de contraseña, fue posible procesar la clave privada y obtener su correspondiente
representación pública. El examen de la información asociada al material recuperado permitió identificar una
referencia a la identidad propietaria de la clave, proporcionando el contexto necesario para orientar los posteriores
intentos de autenticación.

<img src="assets/20.png">

La correlación de esta información permitió identificar al usuario  trivia como la identidad asociada al material
criptográfico comprometido. En  consecuencia, se inició una conexión contra  el servicio  SSH expuesto  en el
puerto TCP/22, especificando dicha cuenta y utilizando la clave privada recuperada junto con su correspondiente
frase de contraseña.

<img src="assets/21.png">

La  autenticación se completó satisfactoriamente, permitiendo establecer una  sesión interactiva SSH  bajo la
identidad   trivia.   Este   resultado   confirmó   que   el   material   criptográfico   almacenado   en   el   bucket   internal
conservaba validez operativa como mecanismo de autenticación en el sistema examinado.

<p align="center"><strong><u>Privilege Escalation</u></strong></p>

Una vez establecido el acceso interactivo al sistema mediante el servicio SSH bajo la identidad trivia, se procedió
a examinar las atribuciones administrativas delegadas a dicha cuenta, con el propósito de identificar posibles
mecanismos de escalada de privilegios derivados de configuraciones permisivas o de la ejecución de componentes
con capacidades superiores a las del usuario autenticado.

<img src="assets/22.png">

La enumeración de los privilegios definidos en la política de sudo reveló que la identidad trivia estaba autorizada
para ejecutar el binario /usr/bin/facter con los privilegios del superusuario root, sin necesidad de proporcionar una
contraseña.   Esta   delegación   resultaba   especialmente   significativa   debido   a   las   características   funcionales   del
ejecutable   autorizado   y   a   su   capacidad   para   incorporar   componentes   definidos   por   terceros   durante   el
procesamiento de la información del sistema.

Facter constituye una herramienta de recopilación y caracterización de información del sistema perteneciente al
ecosistema   de   automatización   y   gestión   de   configuraciones   de   Puppet.   Su   funcionamiento   permite   obtener
información estructurada sobre diversos atributos del entorno de ejecución, entre ellos el sistema operativo, las
características del hardware y la configuración de red. Adicionalmente, incorpora un mecanismo de extensibilidad
mediante hechos personalizados (custom facts), que pueden implementarse utilizando código Ruby y cargarse
dinámicamente durante la ejecución de la herramienta.

<img src="assets/23.png">

Esta capacidad introducía una implicación de seguridad determinante: si un usuario sin privilegios administrativos
podía controlar la procedencia de los archivos Ruby cargados por una instancia de facter ejecutada como root, el
código incorporado podía llegar a ejecutarse bajo el contexto de seguridad del superusuario. En consecuencia, la
combinación   de   una   delegación   privilegiada   insuficientemente   restringida   y   un   mecanismo   de   carga   de
componentes externos constituía una posible vía de escalada local de privilegios.

Con objeto de contrastar esta hipótesis, se consultó el repositorio  GTFOBins, donde se documentan distintas
posibilidades de aprovechamiento de ejecutables legítimos en escenarios caracterizados por configuraciones de
permisos   excesivamente   permisivas.   La   revisión   de   la   entrada   correspondiente   a   facter   permitió   identificar
mecanismos basados en la carga de hechos personalizados desde ubicaciones controladas por el usuario.

La primera alternativa examinada recurría a la variable de entorno FACTERLIB, utilizada para indicar a Facter
directorios   adicionales   desde   los   que   incorporar   definiciones   personalizadas.   Sin   embargo,   el   análisis   de   la
configuración de sudo puso de manifiesto que se encontraba habilitada la directiva env_reset, responsable de
restablecer el entorno de ejecución y limitar la propagación de variables procedentes de la sesión invocante. Dado
que FACTERLIB no figuraba entre las variables expresamente autorizadas para su conservación, este mecanismo
no permitía trasladar la configuración deseada al proceso ejecutado con privilegios administrativos.

<img src="assets/24.png">

La imposibilidad de utilizar dicha variable no eliminaba, no obstante, la capacidad de controlar las rutas de carga
de   componentes   externos.   La   segunda   alternativa   identificada   prescindía   de   las   variables   de   entorno   y
aprovechaba el argumento de línea de comandos --custom-dir, cuya finalidad consiste en especificar un directorio
desde el que Facter debe cargar hechos personalizados. La disponibilidad de esta opción se corroboró mediante la
consulta de la ayuda integrada del propio ejecutable.

<img src="assets/25.png">

La relevancia de este comportamiento radicaba en que las restricciones aplicadas al entorno mediante env_reset
no impedían necesariamente proporcionar argumentos al binario autorizado. Por tanto, mientras la política de sudo
permitiera invocar /usr/bin/facter con parámetros controlados por el usuario, subsistía la posibilidad de redirigir la
carga de componentes Ruby hacia una ubicación arbitraria del sistema de archivos.

Para comprobar la viabilidad de esta vía de escalada, se preparó previamente el directorio /tmp/usuario/, dentro
del cual se alojó el archivo exploit.rb. Este componente contenía la instrucción Ruby exec("/bin/bash"), destinada
a sustituir el proceso en ejecución por una instancia del intérprete de comandos Bash.

La   fase   de   explotación   consistió   en   invocar   el   ejecutable   facter   mediante   sudo,   especificando   el   directorio
/tmp/usuario/ a través del argumento --custom-dir. Al procesar los hechos personalizados presentes en la ubicación
indicada, la herramienta cargó el archivo Ruby preparado y ejecutó su contenido bajo el contexto de privilegios
heredado del proceso principal.

Como resultado, la instrucción incorporada al componente personalizado provocó la ejecución de /bin/bash con
los privilegios del superusuario, proporcionando una sesión de comandos con privilegios de root.

Desde   una   perspectiva   de   seguridad,   la   vulnerabilidad   explotada   no   residía   necesariamente   en   un   defecto
intrínseco de Facter, sino en la interacción entre su funcionalidad legítima de extensibilidad y una política de
delegación de privilegios que no restringía adecuadamente los argumentos admitidos durante su ejecución. La
autorización concedida a trivia permitía utilizar un ejecutable capaz de interpretar código externo sin establecer
controles efectivos sobre la procedencia de dicho código.

Asimismo, el resultado evidenció las limitaciones de confiar exclusivamente en el saneamiento del entorno como
mecanismo   de   contención.   Aunque   la   directiva   env_reset   impedía   aprovechar   directamente   la   variable
FACTERLIB, la existencia del argumento --custom-dir proporcionaba una vía funcionalmente equivalente que
permanecía accesible mediante la interfaz de línea de comandos del programa.

En   consecuencia,   la   delegación   administrativa   sobre   /usr/bin/facter   constituyó   un   mecanismo   indirecto   de
ejecución arbitraria de código privilegiado, permitiendo superar la separación de privilegios entre la cuenta trivia
y el superusuario del sistema.

La   obtención  de  una  sesión  con  privilegios  de  root  representó  la  culminación  de  la   cadena   de  compromiso
identificada durante la evaluación, que había progresado desde la explotación de una deficiencia de autorización.

<img src="assets/26.png">
en Camaleon CMS hasta el acceso a credenciales de almacenamiento, la recuperación de material criptográfico
SSH y, finalmente, el compromiso del contexto de ejecución de máxima autoridad del sistema operativo.


