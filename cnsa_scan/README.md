# cnsa_scan

Colector activo para `dns_tool`. Descubre nombres bajo los dominios que posees,
los resuelve, enumera qué acepta cada endpoint TLS, identifica el software web,
avisa de las direcciones que ahora responden por otra organización y deja el
informe hecho. Escanea solo
hosts propios o con autorización.

Resumen corto en inglés: `SUMMARY.md`. Arranque rápido en inglés: `../QUICK-README.md`.

## Uso rápido

```
cd dns-tool
.venv/bin/python -m cnsa_scan --wordlist
```

No hace falta nada más: lee `domains.txt`, parte de los nombres del escaneo
anterior, busca los nuevos, escanea el TLS y deja todo en una sola carpeta,
`output/<fecha y hora UTC>/`. Empieza por `findings.md`.

| Fichero | Contenido |
|---|---|
| `findings.md` | Qué arreglar, lo más urgente primero. |
| `hosts.csv` | Una fila por nombre: estado, cambio desde el escaneo anterior, dirección, proveedor, certificado y versiones TLS. |
| `index.html` | Evaluación CNSA de `dns_tool`. `inventory.csv`, `.json` y `.sqlite` llevan los mismos datos. |
| `third-party-addresses.json` | Direcciones tuyas que responden con el certificado de otra organización. |
| `web.html`, `web.csv` | Con `--fingerprint`: el software de cada servicio web. |
| `discovery.json`, `dns.json`, `certs.json`, `tls.json`, `web.json` | La evidencia. |
| `domains.discovered.txt` | Dominios ajenos a `domains.txt` vistos en certificados. Si alguno es tuyo, añádelo y repite. |

Lo que se guarda junto a la herramienta para la próxima vez:

| Fichero | Para qué |
|---|---|
| `domains.txt` | Los dominios que se escanean, uno por línea. |
| `notes.txt` | Notas que salen en el informe, una por línea. Sirve para dominios parecidos que no se escanean. |
| `wordlists/subdomains.txt` | Lista que usa `--wordlist` si no se indica otra. |
| `signatures/web.yaml` | Los productos que reconoce `--fingerprint`. |
| `output/` | Cada escaneo parte del más reciente: conserva al menos esa carpeta. |

Con siete dominios y unos 500 hosts tarda alrededor de una hora, casi toda en el
TLS. Sin `--wordlist` ahorra unos minutos, pero no prueba nombres. En una zona
detrás de Cloudflare los certificados comodín esconden los hosts, y probar
nombres es la única forma de encontrar los nuevos.

El escaneo sale con la IP pública del equipo. Si los hosts tienen monitoreo,
lo registran: `findings.md` da la hora de inicio y de fin para descontarlo.

## Qué es CNSA

CNSA es la *Commercial National Security Algorithm Suite*, la lista de
algoritmos criptográficos que la NSA exige en sistemas de seguridad nacional de
EE. UU. y que muchos clientes gubernamentales y de defensa piden a sus
proveedores. Hay dos versiones y `policies/cnsa.yaml` codifica las dos:

| Perfil | Qué exige en TLS y certificados |
|---|---|
| **CNSA 1.0** (2016, perfil TLS en RFC 9151) | TLS 1.2 o 1.3, AES-256-GCM, SHA-384, intercambio de claves ECDH P-384 o DH de 3072 bits o más, certificados ECDSA P-384 o RSA de 3072/4096 bits firmados con SHA-384. RSA-2048 y P-256 quedan fuera. |
| **CNSA 2.0** (2022, actualizada 2024) | Algoritmos post-cuánticos: intercambio de claves ML-KEM-1024 (FIPS 203) y firmas ML-DSA-87 (FIPS 204), sobre TLS 1.3 con `TLS_AES_256_GCM_SHA384`. La NSA pide soporte en software y servicios web nuevos a partir de 2025 y migración completa entre 2030 y 2033. |

El informe de `dns_tool` da, por cada nombre, capa y puerto, un estado por
perfil: `COMPLIANT`, `NON-COMPLIANT` o `UNKNOWN` (falta evidencia). Sin los
exports de zona ninguna fila puede salir `COMPLIANT`.

## Requisitos

- El virtualenv de `dns_tool` (`python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`).
  En un Debian sin `python3-venv` sirven los paquetes del sistema: `apt install
  python3-dnspython python3-jinja2 python3-yaml` y
  `python3 -m venv --without-pip --system-site-packages .venv`.
- `openssl` 3.5 o superior en PATH para sondear ML-KEM y ML-DSA. Con un OpenSSL
  más antiguo el escaneo funciona, pero los campos post-cuánticos quedan vacíos
  y las filas se marcan incompletas. Comprobar: `openssl list -kem-algorithms | grep MLKEM1024`.
- Opcional: `subfinder` en PATH (agrega unas 30 fuentes pasivas).

## De dónde salen los nombres

1. **Tus exports** (`--zone`, `--dns-export`): completos para las zonas que cubren.
2. **El escaneo anterior**: el `hosts.csv` más reciente de `output/`. Así un
   nombre no se pierde porque una fuente falle hoy. `--previous` indica otro.
3. **crt.sh**, por dominio y por zona hija. Corta las respuestas largas en unos
   5.000 certificados y pierde los más nuevos, así que en ese caso se piden
   aparte los vigentes. Cuando falla, reintenta; si está caído, sigue sin él y
   lo anota.
4. **Certspotter**: certificados vigentes. Sin clave admite unas diez consultas
   por hora, así que cada escaneo guarda en `discovery.json` hasta dónde leyó y
   el siguiente solo pide lo nuevo. Con muchos dominios nuevos el primero puede
   quedarse corto: queda anotado y el siguiente continúa.
5. **Zonas hijas**: cada nivel por encima de un nombre conocido se prueba por si
   está delegado. Las zonas que aparecen se buscan igual que los dominios.
6. **Lista de palabras** (`--wordlist`): en cada dominio y zona hija,
   preguntando a los servidores de la propia zona. Así no pasa por un resolver
   público, que en las zonas de Cloudflare con DNSSEC da por bueno cualquier
   nombre. Las zonas con comodín se saltan (todo respondería).
7. **Certificados y redirecciones vistos al escanear**: si uno nombra otro host
   tuyo, también se escanea.

## Direcciones de otras organizaciones

Antes de enumerar un endpoint se hace un solo saludo TLS y se mira de quién es
el certificado. Si nombra dominios públicos y ninguno es tuyo, la dirección
responde por otra organización: normalmente se liberó y el proveedor la dio a
otro cliente. El host se anota en `third-party-addresses.json`, abre
`findings.md`, sale avisado en la página y no se enumera.

- Solo se juzgan direcciones públicas escritas en tus zonas. Un alias a un
  servicio externo (`shop.example.com` → proveedor) presenta con normalidad el
  certificado del proveedor: se enumera y sale como certificado que no cubre el
  nombre.
- Un certificado autofirmado, sin nombres o con nombres internos (`.local`,
  `.internal`) no dice de quién es la dirección y no cuenta.
- Se miran todas las direcciones de cada nombre; solo se enumera la primera.
- Si el certificado es de otro dominio tuyo que falta en `domains.txt`, el aviso
  es falso: añade el dominio y repite.

## Ejemplo con exports de zona

Caso: la empresa posee `example.com` y `example.net`, el DNS público está en
Route 53 y sospechas que hay subdominios olvidados en otros proveedores.

**1. Exportar las zonas que controlas** (cuantas más, mejor; sin ellas todo queda UNKNOWN):

```
mkdir exports
aws route53 list-resource-record-sets --hosted-zone-id Z0123ABC > exports/example.com.json
aws route53 list-resource-record-sets --hosted-zone-id Z0456DEF > exports/example.net.json
```

**2. Primera pasada, solo descubrimiento** (no toca ningún host ni escribe informe):

```
.venv/bin/python -m cnsa_scan --out scan/ \
    --dns-export exports/example.com.json --dns-export exports/example.net.json \
    --no-tls
```

```
child zone: lab.example.com
crt.sh example.com: 148 names on 310 certificates
crt.sh lab.example.com: 12 names on 20 certificates
resolving 97 names
97 names, 0 TLS services, 1 new apex candidates
classes: {'dangling_cname': 1, 'dead': 19, 'delegation': 2, 'in_export': 61, 'not_in_export': 17, 'stale': 3}
results: scan/discovery.json
```

Cómo leerlo y qué hacer con cada clase, mirando `scan/discovery.json`:

```
.venv/bin/python -c "
import json
for n, e in json.load(open('scan/discovery.json'))['names'].items():
    if e['classes'] and 'in_export' not in e['classes']:
        print(n, e['classes'], e['sources'])"
```

| Clase | Significado | Acción |
|---|---|---|
| `in_export` | Está en uno de los exports que diste. | |
| `not_in_export` | No está en ningún export que diste. Vive en una zona o proveedor que no inventariaste. | Localizar quién sirve ese nombre (`dig NS` del padre) y exportar esa zona. |
| `delegation` | Zona hija (`lab.example.com`) con sus propios servidores. | Exportar también esa zona y repetir. |
| `lame_ns` | Zona hija con un servidor que no responde por ella. | Corregir la delegación: si el servidor se puede volver a contratar, se puede secuestrar la zona. |
| `stale` | Está en tu export pero responde NXDOMAIN. | Registro muerto; limpiar. |
| `dangling_cname` | Alias a un destino que ya no existe, a sí mismo o a un CDN sin dirección. Riesgo de takeover. | Borrar el registro o recuperar el destino. |
| `dead` | Lo vio alguna fuente (hubo certificado) pero hoy no resuelve. | Confirmar que se retiró a propósito. |
| `wildcard_answer` | Responde solo porque la zona tiene un comodín. | Mirar el comodín, no el nombre. |
| `third_party_address` | Su dirección responde con el certificado de otra organización. | Borrar el registro o apuntarlo a una dirección tuya. |
| `out_of_range` | Su dirección no está en los bloques de `--ranges`. | |

**3. Segunda pasada con escaneo TLS** (ya con las zonas hijas exportadas):

```
.venv/bin/python -m cnsa_scan \
    --dns-export exports/example.com.json --dns-export exports/example.net.json \
    --zone lab.example.com=exports/lab.example.com.zone
```

```
resolving 112 names
probing 530 endpoints with /usr/bin/openssl (ML-KEM: True)
  www.example.com:443 2 versions
  mail.example.com:25 1 versions
  old.example.com:443 WARNING: 203.0.113.9 answers for app.example.org
  vpn.example.net:443 4 versions errors=1
112 names, 83 TLS services, 0 new apex candidates
131 rows · output/20270110T101500Z/index.html
cnsa_1_0 {'NON-COMPLIANT': 74, 'UNKNOWN': 49, 'COMPLIANT': 8}
cnsa_2_0 {'NON-COMPLIANT': 82, 'UNKNOWN': 49, 'COMPLIANT': 0}
WARNING: 1 host answers with another organization's certificate. They come first in findings.md
results: output/20270110T101500Z/findings.md
```

Cada línea es un endpoint vivo: cuántas versiones TLS acepta y si alguna
sonda falló (`errors=`), en cuyo caso esa fila se marca `complete=false`.
Los puertos cerrados no aparecen.

En `index.html` hay una fila por nombre, capa y puerto, con hallazgos (`RSA-2048
certificate`, `Non-approved key exchange: P-256`, `Deprecated TLS version:
TLS1.0`…) y, en las filas `UNKNOWN`, qué evidencia falta.

**4. Hosts detrás de CDN** (opcional): el escaneo solo ve el edge. Crear
`origins.txt` con `www.example.com=203.0.113.10` y repetir con
`--origins origins.txt`; el origen sale como fila aparte, `layer=origin`.

**5. Vista interna** (opcional): repetir desde la red corporativa con
`--vantage internal --resolvers <DNS interno>`. La carpeta termina en
`-internal` y se compara solo con escaneos internos.

Para volver a evaluar con más exports sin escanear otra vez:

```
.venv/bin/python -m dns_tool --dns exports/example.com.json \
    --discovery scan/discovery.json --dns scan/dns.json --certs scan/certs.json --tls scan/tls.json \
    --out report/
```

## Opciones

### `--domains domains.txt`

Un dominio por línea (`example.com`, `example.net`). Define el alcance: todo
nombre fuera de estos dominios se descarta. Si hay un `notes.txt` en la misma
carpeta, sus líneas salen en el informe.

### `--zone ORIGIN=FICHERO` (export de zona)

`FICHERO` es la zona DNS exportada en formato BIND desde tu servidor DNS
**autoritativo**: el listado completo de registros que tú publicas. `ORIGIN` es
el nombre de la zona (`example.com`). Es la fuente más importante: solo con ella
el motor sabe que un nombre existe en tu DNS y puede pasar de `UNKNOWN` a
`COMPLIANT`. Lo que el colector descubre por sí mismo (CT, PTR, fuerza bruta)
es solo observación.

Cómo obtener el fichero según dónde esté la zona:

| Dónde está la zona | Cómo exportarla | Opción |
|---|---|---|
| BIND / servidor propio | Copiar el fichero de zona (`/etc/bind/zones/db.example.com`) o `dig @ns1.example.com example.com AXFR > example.com.zone` (AXFR tiene que estar permitido para tu IP o con clave TSIG) | `--zone example.com=example.com.zone` |
| Windows DNS (Active Directory) | `Export-DnsServerZone -Name example.com -FileName example.com.zone` deja el fichero en `%SystemRoot%\System32\dns\` | `--zone example.com=example.com.zone` |
| AWS Route 53 | `aws route53 list-resource-record-sets --hosted-zone-id Z0123 > route53.json` (repetir por cada hosted zone y cada cuenta) | `--dns-export route53.json` |
| Cloudflare | Panel: DNS > Records > Export (formato BIND) o API `GET /zones/{id}/dns_records?per_page=5000` (JSON, incluye `proxied`) | `--zone example.com=export.txt` o `--dns-export records.json` |
| Azure DNS / GCP Cloud DNS | `az network dns record-set list --zone-name example.com -g RG -o json` o `gcloud dns record-sets export example.com.zone --zone=NAME` | `--dns-export` o `--zone` |

Repite `--zone` o `--dns-export` por cada zona, incluidas las zonas hijas
delegadas (`dev.example.com` con sus propios NS). El colector busca él solo en
las zonas hijas y las lista en `findings.md`, para que sepas qué exports faltan.

### `--resolvers IP[,IP]`

Servidor DNS al que el colector pregunta. Sin esta opción usa el resolver del
sistema (normalmente uno público). Razones para indicar uno propio:

- El barrido PTR lanza miles de consultas; contra un resolver público filtras
  tus nombres a un tercero y te pueden limitar. La lista de palabras no pasa por
  él: va a los servidores de cada zona, salvo que no respondan.
- Con `--vantage internal` necesitas el DNS interno (el de Active Directory o
  el de la red corporativa) para ver las zonas de split-horizon.
- La detección de comodines y los `NXDOMAIN` son más fiables preguntando cerca
  de la fuente.

Tiene que ser **recursivo** (el DNS corporativo). Un servidor solo
**autoritativo** (`dig NS example.com +short` te dice cuáles son) responde a tus
zonas pero no resuelve destinos externos de CNAME ni zonas hijas en otros
servidores, así que las clases `dangling_cname`, `delegation` y `out_of_range`
quedarían sin evaluar.

### `--axfr`

Pide la zona completa (AXFR) una vez a cada servidor DNS de cada dominio y zona
hija. Solo deberían obtenerla los secundarios. No cambia nada en el servidor, pero
la petición queda en sus registros y puede disparar una alerta. `run.sh` la
incluye siempre, salvo con `--no-axfr`; en `python -m cnsa_scan` hay que pedirla.

| Resultado | Significado |
|---|---|
| `open` | Entregó la zona. Sale en `findings.md`, y los nombres recibidos se añaden al escaneo. |
| `refused` | La negó o cerró la conexión: es lo correcto. |
| `no answer` | No contestó por TCP. No demuestra que esté cerrado para otros. |
| `not checked` | El servidor no tiene una dirección IPv4 pública. |

El detalle por servidor queda en `zone_transfers`, dentro de `discovery.json`.
Se prueba una sola dirección IPv4 por servidor.

Para comprobar solo esto, sin lista de palabras ni TLS:

```
.venv/bin/python -m cnsa_scan --domains domains.txt --axfr --no-tls \
    --no-crtsh --no-certspotter --no-subfinder
```

### `--fingerprint` y `--fingerprint-only`

Identifica el software que responde en cada servicio web. `run.sh` lo incluye
siempre, salvo con `--no-fingerprint`; en `python -m cnsa_scan` hay que pedirlo.
Los datos salen en `web.html`, `web.csv`, `web.json`, en las columnas `web_ports`,
`web_title` y `web_software` de `hosts.csv` y en el dashboard.

`--fingerprint-only` (`-fp` en `run.sh`) hace solo esto, sobre los nombres de
`domains.txt`, su `www` y los del escaneo anterior. No consulta crt.sh,
Certspotter ni subfinder, y no evalúa el TLS. Se puede combinar con `--zone`,
`--previous`, `--wordlist` u `--origins`. Su carpeta termina en `-fp` y el
siguiente escaneo no parte de ella.

Qué pide a cada servicio:

- Puertos: los de `--ports`, menos los de correo y LDAP, y sin TLS los de
  `--http-ports` (80 y 8080). En el escaneo completo, solo los que tuvieron TLS.
  Detrás de un CDN, solo 443 y 80: en los demás responde lo mismo.
- `GET /`, las redirecciones que no salen de ese servicio (hasta 5) y el icono.
  Una redirección a otro sitio se anota en `redirects_to` y no se visita.
- Lee como mucho 512 KB por respuesta y dedica a cada servicio 5 veces
  `--timeout`. Guarda los nombres de las cookies, no sus valores.
- Si la dirección es tuya y el certificado de otra organización, no pide nada.

Para añadir un producto basta una línea en `signatures/web.yaml`, dentro de su
categoría:

```yaml
Application:
  Mi portal: {title: '^Mi portal', headers: {x-mi-portal: '%v'}, implies: PHP}
```

`%v` es el número de versión. La cabecera del fichero explica cada pista. Si hay
un error, el escaneo no empieza y dice en qué producto está.

`web.json` guarda la pista de cada acierto (`clue`), para comprobar un resultado
dudoso, y el hash del icono (`icon`), el mismo número que usa Shodan: dos hosts
con el mismo icono suelen ser el mismo producto.

### `--ranges CIDR[,CIDR]`

Bloques IP que te pertenecen (los que figuran en el RIR o te asignó el ISP).
Dos usos: barrido PTR de cada dirección (encuentra nombres de zonas que nadie
exportó) y clase `out_of_range` para nombres cuyas IP no están en tus bloques
(SaaS, CDN, hosting de terceros). Bloques mayores de /16 se omiten.

### `--origins FICHERO`

Líneas `fqdn=ip[:puerto]`. Para hosts detrás de un CDN, el escaneo externo solo
ve el edge; aquí indicas la IP real del origen y se escanea con SNI del FQDN,
reportado como `layer=origin`.

### `--vantage internal`

Ejecución desde dentro de la red. Las filas salen como `layer=direct`,
`provider=internal` y no se infiere CDN. Desde fuera (`external`), los nombres
con direcciones internas se listan pero no se sondean: esa dirección sería otra
máquina cercana al escáner.

### Otras

`--no-crtsh`, `--no-certspotter` y `--no-subfinder` apagan esas fuentes;
`--ports`, `--concurrency` y `--timeout` ajustan el escaneo. `--help` las lista todas.

## Cómo enumera TLS

ClientHello crudo por eliminación para las suites de cada versión (SSL 3.0 a
TLS 1.3); HelloRetryRequest con `key_share` vacío para los grupos de TLS 1.3
(P-384, FFDHE, ML-KEM-1024, híbridos); lectura de ServerKeyExchange para curva,
tamaño DHE y esquema de firma en TLS 1.2; handshakes completos con
`openssl s_client` para la cadena de certificados y los esquemas de firma de
TLS 1.3 (`-sigalgs`, uno por handshake). `complete` solo es `true` cuando cada
sonda obtuvo respuesta definitiva; si no, el motor deja la fila en `UNKNOWN`.

Puertos por defecto: 443, 8443, 4443, 465, 993, 995, 636. Los hosts que
aparecen como MX se sondean además en 25 y 587 con STARTTLS.

El HTTP sin TLS no se evalúa: solo se abre para identificar el software.

Pendiente: vhost fuzzing sin DNS (`ffuf -H Host:`), STARTTLS LDAP en 389 (636
sí), SSL 2.0, enumerar todas las IP de cada host.

## Pruebas

```
.venv/bin/python -m unittest
```

Usan servidores DNS, web y TLS en la propia máquina: no salen a la red.
