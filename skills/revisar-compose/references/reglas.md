# Reglas: motivo, arreglo y excepciones

Los nombres coinciden con los que imprime el script.

## Control del servidor

**privilegiado** (crítico). `privileged: true` quita casi todo el aislamiento. Arreglo: quitarlo y dar solo el dispositivo (`devices:`) o la capacidad (`cap_add:`) que haga falta. Excepción poco común: Docker dentro de Docker en una máquina dedicada.

**socket-docker** (crítico). Quien accede a `docker.sock` puede crear un contenedor que monte todo el disco. Montarlo con `:ro` no lo evita: protege el archivo, no lo que se pide a través de él ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)). Arreglo: quitarlo si no es imprescindible; si solo necesita consultar contenedores, usar un proxy del socket que limite las peticiones. Excepción: gestores como Portainer. No deben ser accesibles desde internet.

**capacidad** (crítico, alto o medio). `ALL`, `SYS_ADMIN` y `SYS_MODULE` equivalen casi a `privileged`. `NET_ADMIN` y `NET_RAW` son normales en WireGuard, Tailscale o Pi-hole con DHCP.

**ruta-sensible** (alto). Montar `/`, `/etc` o `/var` deja leer claves y configuración del servidor, y modificarlas si no es de solo lectura. Arreglo: montar solo la subcarpeta necesaria, con `:ro` si no escribe. Excepción: agentes de monitorización o de copias, siempre con `:ro`.

**disco-servidor** (alto). Pasar un disco en `devices:` (`/dev/sda`, `/dev/nvme0n1`, `/dev/mapper/...`) o todo `/dev` deja leer el disco entero sin respetar los permisos de los archivos, y escribir en él salvo que termine en `:r`. Arreglo: montar solo la carpeta necesaria en `volumes:`. Excepción: herramientas que leen el estado SMART, como Scrutiny; dales solo los discos que vigilan.

**usuarios-host** (bajo). `userns_mode: host` saca al contenedor de la separación de usuarios (`userns-remap`), que hace que root dentro del contenedor no sea root en el servidor ([Docker](https://docs.docker.com/engine/security/userns-remap/)). Si no la tienes activada en Docker, no cambia nada. Arreglo: quitarlo y comprobar los permisos de los volúmenes.

**aislamiento** (alto). `seccomp:unconfined`, `apparmor:unconfined` y `label:disable` apagan protecciones que vienen activadas. Arreglo: quitarlos y comprobar si el servicio funciona.

**espacio-host** (alto). `pid: host` deja ver los procesos del servidor. Excepción: monitorización como node-exporter.

**no-new-privileges** (bajo). Evita que un proceso gane permisos dentro del contenedor. Arreglo: `security_opt: ["no-new-privileges:true"]`. Puede romper imágenes que usan `sudo`; hay que probar.

## Red

**servicio-interno-expuesto** (alto). Una base de datos o caché publicada queda al alcance de toda la red. Los servicios del mismo compose ya se ven por su nombre (`db:5432`) sin publicar nada. Arreglo: borrar `ports:` o, para entrar desde el propio servidor, `127.0.0.1:5432:5432`.

**puerto-publicado** (medio). Sin IP delante, el puerto se abre en todas las interfaces. En Linux, el tráfico de los puertos publicados se desvía antes de pasar por ufw, así que un `ufw deny` no lo bloquea ([Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw)). Arreglo: `127.0.0.1:PUERTO:PUERTO` si hay proxy inverso en el servidor, o la IP de la VPN. En versiones de Docker anteriores a la 28.0.0, otros equipos de la misma red local podían llegar a puertos publicados en `127.0.0.1` ([Docker](https://docs.docker.com/engine/network/port-publishing/)). Excepción: el proxy inverso (80 y 443), un DNS o un servicio pensado para toda la casa.

**puerto-variable** (bajo). La IP depende de una variable sin valor por defecto. Si está vacía, puede quedar abierto en todas las interfaces.

**red-host** (medio). El contenedor usa la red del servidor sin aislamiento. Excepción habitual: Home Assistant o servidores multimedia que descubren dispositivos.

## Contraseñas

**clave-tipica** (alto). Contraseñas como `admin` o `changeme`, también cuando son el valor por defecto de una variable (`${CLAVE:-admin}`). Arreglo: una contraseña larga y aleatoria, y `${CLAVE:?falta CLAVE}` para que no arranque sin ella.

**secreto-en-claro** (alto). El valor está escrito en el compose. Arreglo: pasarlo a `.env`, añadir `.env` a `.gitignore` y dejar un `.env.example` sin valores reales. Mejor aún, [secrets de Compose](https://docs.docker.com/compose/how-tos/use-secrets/) si la imagen acepta variables terminadas en `_FILE`. Si llegó a un repositorio, hay que cambiarlo.

**sin-contrasena** (alto). `POSTGRES_HOST_AUTH_METHOD=trust` o `MYSQL_ALLOW_EMPTY_PASSWORD` dejan entrar sin contraseña. Solo es aceptable en pruebas desechables sin puertos publicados.

## Imágenes

**imagen-sin-version** (bajo). Con `latest` no sabes qué versión corre ni puedes volver atrás. Arreglo: fijar una versión y actualizar de forma consciente. No inventes el número: míralo en la página de la imagen.

## Lo que el script no revisa

- El contenido de `.env`, `env_file`, `include` y `extends`.
- Secretos en `command`, `entrypoint` o `labels`.
- Vulnerabilidades de las imágenes. Para eso hay herramientas como Trivy.
- El router, el proxy inverso y la configuración interna de cada servicio.
