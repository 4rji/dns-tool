# run.sh

Busca los subdominios de una lista de dominios, revisa su TLS y sus certificados, identifica su software web y genera
los informes y el dashboard. Todo con un comando:

```sh
./run.sh dominios.txt
```

Escanea solo dominios tuyos o con autorización. El escaneo es activo y sale con la IP pública de tu máquina.

## La lista

Un dominio o subdominio por línea, sin `https://` ni `*.`. Los comentarios con `#` son válidos y el archivo puede
llamarse como quieras y estar en cualquier carpeta.

```
example.com
vpn.example.net   # comentario opcional
```

Si `example.com` está en la lista, no hace falta añadir sus subdominios: ya los busca.

## Qué comando usar

| Quiero | Comando |
|---|---|
| Escaneo completo | `./run.sh dominios.txt` |
| Revisar solo los nombres de la lista (rápido) | `./run.sh subdominios.txt --wordlist /dev/null --no-crtsh --no-certspotter --no-subfinder` |
| Solo el fingerprint web: qué software responde en cada host | `./run.sh dominios.txt -fp` |
| Solo buscar subdominios, sin conectarse a los hosts | `./run.sh dominios.txt --no-tls` |
| Solo comprobar la transferencia de zona (AXFR) | `./run.sh dominios.txt --no-tls --wordlist /dev/null --no-crtsh --no-certspotter --no-subfinder` |
| Escaneo completo sin AXFR | `./run.sh dominios.txt --no-axfr` |
| Escaneo completo sin abrir las páginas | `./run.sh dominios.txt --no-fingerprint` |
| Escaneo completo sin la validación por IA | `./run.sh dominios.txt -sk` |
| Escaneo completo con la validación por IA, sin preguntar | `./run.sh dominios.txt -y` |
| Escaneo con la zona exportada | `./run.sh dominios.txt --zone example.com=/ruta/example.com.zone` |

El modo rápido también puede incluir `www.<nombre>`, lo que ya conocía del escaneo anterior y otros nombres por debajo
de los tuyos que aparezcan en sus certificados.

## Qué hace, en orden

1. Crea `.venv` e instala las dependencias, si faltan.
2. Valida la lista.
3. Mira si Codex y Claude están disponibles y pregunta cuáles revisarán el informe.
4. Busca nombres: escaneo anterior, Certspotter, subfinder (si está instalado), crt.sh, AXFR y lista de palabras.
   Repite la búsqueda en cada subzona que encuentra.
5. Resuelve los nombres por DNS.
6. Revisa el TLS y los certificados de cada host.
7. Abre una vez la portada de cada servicio web para identificar su software.
8. Genera los informes y el dashboard, y lo abre si hay escritorio.
9. Pide a los revisores elegidos que comparen el dashboard con los datos del escaneo y muestra un resumen.

Con 7 dominios y unos 500 hosts tarda alrededor de una hora. La lista de palabras prueba unos 20.900 nombres por cada
línea y subzona, y no muestra progreso. Los resultados se escriben al final: si usas SSH, ejecútalo dentro de `tmux`.

## Opciones

Van después del archivo y se pueden combinar.

| Opción | Efecto |
|---|---|
| `-sk`, `--skip-ai-validation` | No hace la validación por IA. Puede ir en cualquier posición. |
| `-y`, `--yes` | Hace la validación por IA con los revisores disponibles, sin preguntar. Puede ir en cualquier posición. |
| `-fp`, `--fingerprint-only` | Hace solo el fingerprint web. Puede ir en cualquier posición. |
| `--no-fingerprint` | Escaneo completo sin el fingerprint web. |
| `--http-ports P,P` | Puertos sin TLS que prueba el fingerprint. Por defecto 80 y 8080. |
| `--no-tls` | Solo descubrimiento. No genera informes ni dashboard, solo `discovery.json`. |
| `--no-axfr` | No pide la transferencia de zona. |
| `--wordlist RUTA` | Usa otra lista de palabras. Con `/dev/null` no prueba ninguna. |
| `--no-crtsh` | No consulta crt.sh. |
| `--no-certspotter` | No consulta Certspotter. |
| `--no-subfinder` | No usa subfinder. |
| `--zone ZONA=RUTA` | Zona exportada en formato BIND. Se puede repetir. |
| `--dns-export RUTA` | Export de Route 53 o Cloudflare (JSON) o CSV propio. Se puede repetir. |
| `--resolvers IP,IP` | Servidores DNS que se usan para consultar. |
| `--ranges CIDR,CIDR` | Tus bloques de IP: busca nombres por PTR y marca lo que está fuera. |
| `--ports P,P` | Puertos TLS. Por defecto 443, 8443, 4443, 465, 993, 995 y 636. |
| `--origins RUTA` | Servidores reales detrás de un CDN, con líneas `nombre=ip[:puerto]`. |
| `--vantage internal` | Escaneo desde dentro de la red. La carpeta termina en `-internal`. |
| `--previous RUTA` | `hosts.csv` con el que comparar. Por defecto, el del escaneo más reciente. |
| `--concurrency N` | Hosts a la vez. Por defecto 8. |
| `--timeout S` | Segundos de espera. Por defecto 6. |

En las opciones, usa rutas absolutas o relativas a la carpeta del repositorio. La lista de dominios sí puede ser relativa a la
carpeta donde estés.

## Resultados

| Archivo | Contenido |
|---|---|
| `output/<fecha>Z/findings.md` | Qué arreglar, lo más urgente primero. **Empieza aquí.** |
| `output/<fecha>Z/hosts.csv` | Una fila por nombre: estado, IP, proveedor, certificado, versiones TLS y software web. |
| `output/<fecha>Z/web.html` | Fingerprint web: totales por producto y una tabla con filtro. `web.csv` tiene los mismos datos. |
| `output/<fecha>Z-fp/` | Lo mismo, cuando se ejecuta con `-fp`. |
| `output/<fecha>Z/index.html` | Evaluación CNSA detallada. |
| `output/<fecha>Z/discovery.json` | Todos los nombres, de dónde salieron y el resultado de AXFR por servidor. |
| `output/<fecha>Z/scan.log` | Lo que salió en pantalla. |
| `reports/<fecha>Z/index.html` | Dashboard con una pestaña por línea de la lista. |
| `reports/<fecha>Z/ai-validation.md` | Posibles errores del dashboard según Codex y Claude. El `.json` tiene las respuestas completas. |

`output/` y `reports/` contienen datos sensibles, así que git los ignora. Haz tu propia copia de los que quieras
conservar.

## Fingerprint web

Dice qué software y qué versión responde en cada host: CMS, aplicaciones, frameworks, servidores, CDN… En el dashboard es
la columna «Technology»: en el resumen, la aplicación y el servidor web más usados de cada dominio; en «All names», los de
cada host. Al hacer clic se abre el resto.

Con `-fp` hace solo esto, sobre los nombres de la lista, su `www` y todos los del último escaneo. Por eso conviene haber
hecho antes uno completo. No consulta fuentes públicas, no evalúa el TLS y no envía nada a la IA.

- Hace lo mismo que un navegador al abrir la dirección: pide la portada, sigue las redirecciones que no salen de ese
  servicio y pide el icono. No inicia sesión, no recorre la web y no prueba otras rutas.
- Si la dirección responde con el certificado de otra organización, no le pide nada y lo avisa.
- Solo ve lo que la portada enseña. Un producto que se oculta no sale, y la versión es la que dice la página.
- Si un CDN pide comprobar el navegador, lo indica: la web de detrás no se ha visto.
- Los productos están en `signatures/web.yaml`, unos 370. El propio archivo explica cómo añadir los tuyos.

## Validación por IA

**Envía el informe y los datos del escaneo, incluido el software web, a OpenAI, a Anthropic o a los dos**, así que pide confirmación antes de empezar el
escaneo. Primero mira cuáles están instalados y con la sesión iniciada:

| Respuesta | Resultado |
|---|---|
| Enter | Todos los revisores disponibles |
| `1` o `2` | Solo ese revisor, si están los dos |
| `s` | Sin validación, no envía nada |

Con `-y` no pregunta y usa los disponibles. Con `-sk` no hace la validación. Si no hay terminal, como en cron, no envía nada
salvo que uses `-y`.

- Usa tus suscripciones, nunca claves de API. Antes hay que ejecutar una vez `codex login` y `claude auth login`.
- No cambia `index.html`. Si un revisor falla, el otro sigue y el resumen avisa de que la validación no se completó.
- Los revisores se pueden equivocar. Los errores marcados `UNCONFIRMED` citan texto que no está en los archivos.

Los modelos, el esfuerzo y el tiempo máximo se cambian con variables de entorno: están en [README.md](README.md).

## Transferencia de zona (AXFR)

Pide la zona completa una vez a cada servidor DNS. Solo deberían poder obtenerla los servidores secundarios. No cambia
nada en el servidor, pero queda en sus registros.

| Resultado | Significado |
|---|---|
| `refused` | La negó. Es lo correcto. |
| `open` | Entregó la zona completa. Hay que corregirlo. Sale con `WARNING`. |
| `no answer` | No contestó. No demuestra que esté cerrado. |
| `not checked` | El servidor no tiene una IPv4 pública. |

## Mensajes normales

| Mensaje | Qué significa |
|---|---|
| `crt.sh ...: attempt 1 failed: HTTP Error 502` | crt.sh está saturado. Reintenta solo hasta 5 veces y, si no puede, sigue sin él. |
| `Certspotter ...: 0 certificates` | No hay certificados nuevos desde el último escaneo. Los nombres anteriores se conservan. |
| `starting from the N names of ...` | Carga los nombres del último escaneo y descarta los que no son de tu lista. |
| `no earlier scan: only the names of the list ...` | Con `-fp` y sin un escaneo anterior solo mira la lista y su `www`. |
| `child zone: ...` | Encontró una subzona con sus propios servidores DNS y también la revisa. |
| `zone transfer not checked on ...` | Ese nombre no es una zona propia, o no se encontraron sus servidores DNS. |
| `UNKNOWN` en CNSA | Falta evidencia. Sin exportar la zona, ninguna fila puede salir `COMPLIANT`. |

A un subdominio le puede aparecer que falta DMARC aunque lo herede del dominio principal.

Todos los detalles están en [cnsa_scan/README.md](cnsa_scan/README.md).
