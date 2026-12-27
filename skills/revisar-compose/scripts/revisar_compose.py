#!/usr/bin/env python3
"""Revisa la seguridad de uno o varios archivos de Docker Compose.

Solo lee los archivos que se le pasan: no abre .env, no usa la red y no
cambia nada. Los valores que parecen secretos nunca se imprimen.

Uso:     python revisar_compose.py docker-compose.yml [otro.yml ...] [--json] [--idioma en]
Salida:  0 sin hallazgos altos o críticos, 1 si los hay, 2 si algo no se pudo leer.
"""
import argparse
import json
import re
import sys

try:
    import yaml
except ImportError:
    sys.exit("Falta PyYAML. Instálalo con: python -m pip install pyyaml")

NIVELES = ["CRITICO", "ALTO", "MEDIO", "BAJO"]

# Las reglas y los niveles del JSON se llaman igual en todos los idiomas; solo cambia el texto.
TEXTOS = {
    "es": {
        "privilegiado": "privileged: true da al contenedor casi el mismo control que root en el servidor",
        "socket": "monta {ruta}: quien controle el contenedor controla el servidor, aunque esté en solo lectura",
        "ruta": "monta {ruta} del servidor",
        "capacidad": "añade la capacidad {cap}",
        "capacidad_media": "añade la capacidad {cap}; normal en VPN y DNS, revisa si aquí hace falta",
        "aislamiento": "desactiva una protección del sistema ({opcion})",
        "no_new_privileges": "falta security_opt: no-new-privileges:true",
        "espacio_host": "{clave}: host comparte ese espacio con el servidor",
        "red_host": "network_mode: host expone todos los puertos que abra el contenedor, sin aislamiento de red",
        "puerto_variable": "el puerto {puerto} se publica en una IP que depende de una variable; compruébala",
        "servicio_interno": "publica {interno} (puerto {puerto}) {donde}",
        "puerto_publicado": "publica el puerto {puerto} {donde}; en Linux, Docker se salta las reglas de ufw",
        "trust": "POSTGRES_HOST_AUTH_METHOD=trust deja entrar sin contraseña",
        "sin_contrasena": "{variable} permite entrar sin contraseña",
        "clave_tipica": "{variable} usa una contraseña de ejemplo o muy común",
        "secreto": "{variable} tiene el valor escrito en el archivo",
        "secreto_url": "{variable} lleva una contraseña dentro de una URL",
        "sin_version": "{imagen} no fija versión: una actualización puede cambiarla sin avisar",
        "disco": "pasa {ruta} del servidor: el contenedor puede leer el disco entero sin respetar los permisos de los archivos",
        "usuarios_host": "userns_mode: host desactiva la separación de usuarios si Docker la tiene activada",
        "todas": "en todas las interfaces",
        "en_ip": "en {ip}",
        "resumen": "{archivo}: servicios: {servicios}, hallazgos: {hallazgos}",
        "nota": "Nota: {aviso}",
        "include": "usa include: revisa también esos archivos",
        "extends": "{nombre} usa extends: lo heredado no se ha revisado",
        "env_file": "{nombre} usa env_file: su contenido no se ha leído",
        "sin_services": "no tiene una sección services válida",
        "yaml": "YAML no válido",
        "yaml_linea": "YAML no válido en la línea {linea}",
    },
    "en": {
        "privilegiado": "privileged: true gives the container almost the same control as root on the host",
        "socket": "mounts {ruta}: whoever controls the container controls the host, even if it is read-only",
        "ruta": "mounts {ruta} from the host",
        "capacidad": "adds the {cap} capability",
        "capacidad_media": "adds the {cap} capability; normal for VPN and DNS, check whether it is needed here",
        "aislamiento": "turns off a system protection ({opcion})",
        "no_new_privileges": "security_opt: no-new-privileges:true is missing",
        "espacio_host": "{clave}: host shares that namespace with the host",
        "red_host": "network_mode: host exposes every port the container opens, with no network isolation",
        "puerto_variable": "port {puerto} is published on an IP that depends on a variable; check it",
        "servicio_interno": "publishes {interno} (port {puerto}) {donde}",
        "puerto_publicado": "publishes port {puerto} {donde}; on Linux, Docker bypasses ufw rules",
        "trust": "POSTGRES_HOST_AUTH_METHOD=trust allows access without a password",
        "sin_contrasena": "{variable} allows access without a password",
        "clave_tipica": "{variable} uses an example or very common password",
        "secreto": "{variable} has its value written in the file",
        "secreto_url": "{variable} has a password inside a URL",
        "sin_version": "{imagen} does not pin a version: an update can change it without warning",
        "disco": "passes {ruta} from the host: the container can read the whole disk, ignoring file permissions",
        "usuarios_host": "userns_mode: host turns off user separation if Docker has it enabled",
        "todas": "on all interfaces",
        "en_ip": "on {ip}",
        "resumen": "{archivo}: services: {servicios}, findings: {hallazgos}",
        "nota": "Note: {aviso}",
        "include": "uses include: review those files too",
        "extends": "{nombre} uses extends: what it inherits was not reviewed",
        "env_file": "{nombre} uses env_file: its contents were not read",
        "sin_services": "has no valid services section",
        "yaml": "invalid YAML",
        "yaml_linea": "invalid YAML at line {linea}",
    },
}
NIVELES_EN = {"CRITICO": "CRITICAL", "ALTO": "HIGH", "MEDIO": "MEDIUM", "BAJO": "LOW"}

CAPS_CRITICAS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"}
CAPS_MEDIAS = {"NET_ADMIN", "NET_RAW", "DAC_OVERRIDE", "SYS_TIME", "SYS_BOOT"}

# Puertos del contenedor que casi nunca deberían verse desde fuera del servidor.
PUERTOS_INTERNOS = {
    1433: "SQL Server", 1521: "Oracle", 2375: "API de Docker sin cifrar", 2379: "etcd",
    3306: "MySQL/MariaDB", 5432: "PostgreSQL", 5672: "RabbitMQ", 5984: "CouchDB",
    6379: "Redis", 8086: "InfluxDB", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

RUTAS_CRITICAS = {"/", "/etc", "/root", "/boot", "/usr", "/var", "/var/lib/docker", "/proc", "/sys", "/dev"}
RE_DISCO = re.compile(r"^/dev/?$|^/dev/((sd|hd|vd|xvd)[a-z]|nvme\d+n\d|mmcblk\d|md\d|dm-\d|mapper/|disk/)")
SOCKETS = ("docker.sock", "containerd.sock", "podman.sock")

RE_SECRETO = re.compile(
    r"PASSW|PASSPHRASE|(^|_)PASS($|_)|(^|_)PWD$|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|ENCRYPTION_?KEY|CONTRASE|(^|_)CLAVE($|_)",
    re.I)
# Nombres que contienen esas palabras pero no guardan un secreto.
RE_NO_SECRETO = re.compile(
    r"_(FILE|PATH|LENGTH|EXPIR\w*|TTL|LIFETIME|URL|ENABLED|TYPE|ALGORITHM|NAME|ID)$|^(ENABLE|DISABLE|ALLOW|REQUIRE)_", re.I)
RE_URL_CON_CLAVE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]*:([^\s/@]+)@", re.I)
CLAVES_TIPICAS = {
    "admin", "administrator", "root", "password", "passwd", "pass", "changeme", "change_me", "change-me",
    "secret", "default", "example", "test", "1234", "12345", "123456", "12345678", "postgres", "mysql",
    "contraseña", "cambiame", "cámbiame", "toor", "qwerty",
}
BOOLEANOS = {"true", "false", "yes", "no", "on", "off", "0", "1", ""}

RE_VAR = re.compile(r"\$\{(\w+)(?:(:?[-?+])([^{}]*))?\}|\$(\w+)")
SIN_RESOLVER = "\x00"


class Cargador(yaml.SafeLoader):
    """SafeLoader sin números en base 60: Compose lee 22:22 como texto y PyYAML como 1342."""


Cargador.yaml_implicit_resolvers = {
    letra: [(tag, rx) for tag, rx in reglas if tag not in ("tag:yaml.org,2002:int", "tag:yaml.org,2002:float")]
    for letra, reglas in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Cargador.add_implicit_resolver("tag:yaml.org,2002:int", re.compile(r"^[-+]?(0|[1-9][0-9]*)$"), list("-+0123456789"))


def _etiqueta(cargador, _sufijo, nodo):
    """Acepta las etiquetas propias de Compose (!reset, !override)."""
    if isinstance(nodo, yaml.MappingNode):
        return cargador.construct_mapping(nodo, deep=True)
    if isinstance(nodo, yaml.SequenceNode):
        return cargador.construct_sequence(nodo, deep=True)
    return cargador.construct_scalar(nodo)


Cargador.add_multi_constructor("!", _etiqueta)


def resolver(texto):
    """Cambia ${VAR:-valor} por su valor por defecto; el resto queda sin resolver."""
    def cambio(m):
        if m.group(2) in (":-", "-"):
            return m.group(3)
        return SIN_RESOLVER
    return RE_VAR.sub(cambio, str(texto).replace("$$", "\x01")).replace("\x01", "$")


def mensaje(idioma, clave, **datos):
    return TEXTOS[idioma][clave].format(**datos)


def como_lista(valor):
    if valor is None:
        return []
    return valor if isinstance(valor, list) else [valor]


def verdadero(valor):
    return valor is True or str(valor).lower() == "true"


def entorno(valor):
    if isinstance(valor, dict):
        return [(str(k), v) for k, v in valor.items()]
    pares = []
    for linea in como_lista(valor):
        nombre, igual, contenido = str(linea).partition("=")
        pares.append((nombre, contenido if igual else None))
    return pares


def leer_puerto(entrada):
    """Devuelve (ip, puerto del servidor, puerto del contenedor); None si no se sabe."""
    if isinstance(entrada, dict):
        ip = entrada.get("host_ip")
        return (resolver(ip) if ip else "", resolver(entrada.get("published") or "aleatorio"),
                resolver(entrada.get("target") or ""))
    texto = resolver(entrada).split("/")[0]
    if texto.startswith("["):
        ip, _, resto = texto[1:].partition("]")
        partes = [ip] + resto.lstrip(":").split(":")
    else:
        partes = texto.split(":")
    destino = partes[-1]
    publicado = partes[-2] if len(partes) > 1 else "aleatorio"
    return ":".join(partes[:-2]), publicado, destino


def puertos_en(rango):
    try:
        inicio, _, fin = str(rango).partition("-")
        return range(int(inicio), int(fin or inicio) + 1)
    except ValueError:
        return range(0)


def es_local(ip):
    return ip.startswith("127.") or ip in ("::1", "localhost")


def leer_volumen(entrada):
    """Devuelve la ruta del servidor si es un montaje de carpeta, o None."""
    if isinstance(entrada, dict):
        return resolver(entrada.get("source") or "") if entrada.get("type") == "bind" else None
    texto = resolver(entrada)
    if ":" not in texto:
        return None
    origen = texto.split(":")[0]
    return origen if origen.startswith(("/", ".", "~")) else None


def revisar_servicio(nombre, servicio, idioma="es"):
    hallazgos = []

    def anotar(nivel, regla, clave_texto, **datos):
        hallazgo = {"nivel": nivel, "servicio": nombre, "regla": regla, "detalle": mensaje(idioma, clave_texto, **datos)}
        if hallazgo not in hallazgos:  # el mismo puerto en TCP y UDP cuenta una vez
            hallazgos.append(hallazgo)

    if verdadero(servicio.get("privileged")):
        anotar("CRITICO", "privilegiado", "privilegiado")

    for entrada in como_lista(servicio.get("volumes")):
        ruta = leer_volumen(entrada)
        if not ruta:
            continue
        if ruta.endswith(SOCKETS):
            anotar("CRITICO", "socket-docker",
                   "socket", ruta=ruta)
        elif (ruta.rstrip("/") or "/") in RUTAS_CRITICAS:
            anotar("ALTO", "ruta-sensible", "ruta", ruta=ruta)

    for entrada in como_lista(servicio.get("devices")):
        origen = entrada.get("source") if isinstance(entrada, dict) else entrada
        ruta = resolver(origen or "").split(":")[0]
        if RE_DISCO.match(ruta):
            anotar("ALTO", "disco-servidor", "disco", ruta=ruta)

    for cap in como_lista(servicio.get("cap_add")):
        cap = str(cap).upper().removeprefix("CAP_")
        if cap in CAPS_CRITICAS:
            anotar("CRITICO" if cap in ("ALL", "SYS_ADMIN", "SYS_MODULE") else "ALTO", "capacidad", "capacidad", cap=cap)
        elif cap in CAPS_MEDIAS:
            anotar("MEDIO", "capacidad", "capacidad_media", cap=cap)

    opciones = [str(o).lower().replace("=", ":").replace(" ", "") for o in como_lista(servicio.get("security_opt"))]
    for opcion in opciones:
        if opcion.endswith(":unconfined") or opcion == "label:disable":
            anotar("ALTO", "aislamiento", "aislamiento", opcion=opcion)
    if not any(o in ("no-new-privileges", "no-new-privileges:true") for o in opciones):
        anotar("BAJO", "no-new-privileges", "no_new_privileges")

    for clave in ("pid", "ipc"):
        if servicio.get(clave) == "host":
            anotar("ALTO", "espacio-host", "espacio_host", clave=clave)
    if servicio.get("userns_mode") == "host":
        anotar("BAJO", "usuarios-host", "usuarios_host")
    red_host = servicio.get("network_mode") == "host"
    if red_host:
        anotar("MEDIO", "red-host", "red_host")

    for entrada in [] if red_host else como_lista(servicio.get("ports")):
        ip, publicado, destino = leer_puerto(entrada)
        if es_local(ip):
            continue
        visible = publicado.replace(SIN_RESOLVER, "(variable)")
        if SIN_RESOLVER in ip:
            anotar("BAJO", "puerto-variable", "puerto_variable", puerto=visible)
            continue
        interno = next((PUERTOS_INTERNOS[p] for p in puertos_en(destino) if p in PUERTOS_INTERNOS), None)
        donde = mensaje(idioma, "en_ip", ip=ip) if ip not in ("", "0.0.0.0", "::") else mensaje(idioma, "todas")
        if interno:
            anotar("ALTO", "servicio-interno-expuesto", "servicio_interno", interno=interno, puerto=visible, donde=donde)
        else:
            anotar("MEDIO", "puerto-publicado", "puerto_publicado", puerto=visible, donde=donde)

    for variable, valor in entorno(servicio.get("environment")):
        if valor is None:
            continue
        literal = resolver(valor).strip()
        minusculas = literal.lower()
        if variable.upper() == "POSTGRES_HOST_AUTH_METHOD" and minusculas == "trust":
            anotar("ALTO", "sin-contrasena", "trust")
        elif re.search(r"ALLOW_EMPTY_(ROOT_)?PASSWORD$", variable, re.I):
            if minusculas not in ("", "no", "false", "0"):
                anotar("ALTO", "sin-contrasena", "sin_contrasena", variable=variable)
        elif RE_SECRETO.search(variable) and not RE_NO_SECRETO.search(variable):
            if minusculas in BOOLEANOS or SIN_RESOLVER in literal:
                continue
            if minusculas in CLAVES_TIPICAS:
                anotar("ALTO", "clave-tipica", "clave_tipica", variable=variable)
            else:
                anotar("ALTO", "secreto-en-claro", "secreto", variable=variable)
        else:
            url = RE_URL_CON_CLAVE.search(literal)
            if url and SIN_RESOLVER not in url.group(1):
                anotar("ALTO", "secreto-en-claro", "secreto_url", variable=variable)

    imagen = servicio.get("image")
    if imagen and "@sha256:" not in str(imagen):
        final = resolver(imagen).rsplit("/", 1)[-1]
        etiqueta = final.partition(":")[2]
        if SIN_RESOLVER not in final and etiqueta in ("", "latest"):
            anotar("BAJO", "imagen-sin-version", "sin_version", imagen=resolver(imagen))
    return hallazgos


def revisar_archivo(ruta, idioma="es"):
    with open(ruta, encoding="utf-8-sig") as archivo:
        datos = yaml.load(archivo, Loader=Cargador)
    if not isinstance(datos, dict) or not isinstance(datos.get("services"), dict):
        raise ValueError(mensaje(idioma, "sin_services"))
    hallazgos, avisos = [], []
    if datos.get("include"):
        avisos.append(mensaje(idioma, "include"))
    for nombre, servicio in datos["services"].items():
        if not isinstance(servicio, dict):
            continue
        if servicio.get("extends"):
            avisos.append(mensaje(idioma, "extends", nombre=nombre))
        if servicio.get("env_file"):
            avisos.append(mensaje(idioma, "env_file", nombre=nombre))
        hallazgos += revisar_servicio(str(nombre), servicio, idioma)
    hallazgos.sort(key=lambda h: NIVELES.index(h["nivel"]))
    return {"archivo": str(ruta), "servicios": len(datos["services"]), "hallazgos": hallazgos, "avisos": avisos}


def main(argumentos=None):
    for salida in (sys.stdout, sys.stderr):
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Revisa la seguridad de archivos de Docker Compose.")
    parser.add_argument("archivos", nargs="+")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    parser.add_argument("--idioma", "--lang", choices=sorted(TEXTOS), default="es", help="idioma del informe / report language")
    opciones = parser.parse_args(argumentos)
    idioma = opciones.idioma

    informes, fallo = [], False
    for ruta in opciones.archivos:
        try:
            informes.append(revisar_archivo(ruta, idioma))
        except yaml.YAMLError as error:
            # El texto del error puede citar líneas del archivo, así que solo se da la posición.
            marca = getattr(error, "problem_mark", None)
            motivo = mensaje(idioma, "yaml_linea", linea=marca.line + 1) if marca else mensaje(idioma, "yaml")
            print(f"{ruta}: {motivo}", file=sys.stderr)
            fallo = True
        except (OSError, ValueError) as error:
            print(f"{ruta}: {getattr(error, 'strerror', None) or error}", file=sys.stderr)
            fallo = True

    if opciones.json:
        print(json.dumps(informes, ensure_ascii=False, indent=2))
    else:
        for informe in informes:
            print(mensaje(idioma, "resumen", archivo=informe["archivo"], servicios=informe["servicios"],
                        hallazgos=len(informe["hallazgos"])))
            for h in informe["hallazgos"]:
                nivel = NIVELES_EN[h["nivel"]] if idioma == "en" else h["nivel"]
                print(f"  [{nivel}] {h['servicio']}: {h['detalle']} ({h['regla']})")
            for aviso in informe["avisos"]:
                print("  " + mensaje(idioma, "nota", aviso=aviso))
    if fallo:
        return 2
    return int(any(h["nivel"] in ("CRITICO", "ALTO") for i in informes for h in i["hallazgos"]))


if __name__ == "__main__":
    sys.exit(main())
