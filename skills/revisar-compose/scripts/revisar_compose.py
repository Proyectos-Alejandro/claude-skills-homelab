#!/usr/bin/env python3
"""Revisa la seguridad de uno o varios archivos de Docker Compose.

Solo lee los archivos que se le pasan: no abre .env, no usa la red y no
cambia nada. Los valores que parecen secretos nunca se imprimen.

Uso:     python revisar_compose.py docker-compose.yml [otro.yml ...] [--json]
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

CAPS_CRITICAS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"}
CAPS_MEDIAS = {"NET_ADMIN", "NET_RAW", "DAC_OVERRIDE", "SYS_TIME", "SYS_BOOT"}

# Puertos del contenedor que casi nunca deberían verse desde fuera del servidor.
PUERTOS_INTERNOS = {
    1433: "SQL Server", 1521: "Oracle", 2375: "API de Docker sin cifrar", 2379: "etcd",
    3306: "MySQL/MariaDB", 5432: "PostgreSQL", 5672: "RabbitMQ", 5984: "CouchDB",
    6379: "Redis", 8086: "InfluxDB", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

RUTAS_CRITICAS = {"/", "/etc", "/root", "/boot", "/usr", "/var", "/var/lib/docker", "/proc", "/sys", "/dev"}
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


def revisar_servicio(nombre, servicio):
    hallazgos = []

    def anotar(nivel, regla, detalle):
        hallazgo = {"nivel": nivel, "servicio": nombre, "regla": regla, "detalle": detalle}
        if hallazgo not in hallazgos:  # el mismo puerto en TCP y UDP cuenta una vez
            hallazgos.append(hallazgo)

    if verdadero(servicio.get("privileged")):
        anotar("CRITICO", "privilegiado", "privileged: true da al contenedor casi el mismo control que root en el servidor")

    for entrada in como_lista(servicio.get("volumes")):
        ruta = leer_volumen(entrada)
        if not ruta:
            continue
        if ruta.endswith(SOCKETS):
            anotar("CRITICO", "socket-docker",
                   f"monta {ruta}: quien controle el contenedor controla el servidor, aunque esté en solo lectura")
        elif (ruta.rstrip("/") or "/") in RUTAS_CRITICAS:
            anotar("ALTO", "ruta-sensible", f"monta {ruta} del servidor")

    for cap in como_lista(servicio.get("cap_add")):
        cap = str(cap).upper().removeprefix("CAP_")
        if cap in CAPS_CRITICAS:
            anotar("CRITICO" if cap in ("ALL", "SYS_ADMIN", "SYS_MODULE") else "ALTO", "capacidad", f"añade la capacidad {cap}")
        elif cap in CAPS_MEDIAS:
            anotar("MEDIO", "capacidad", f"añade la capacidad {cap}; normal en VPN y DNS, revisa si aquí hace falta")

    opciones = [str(o).lower().replace("=", ":").replace(" ", "") for o in como_lista(servicio.get("security_opt"))]
    for opcion in opciones:
        if opcion.endswith(":unconfined") or opcion == "label:disable":
            anotar("ALTO", "aislamiento", f"desactiva una protección del sistema ({opcion})")
    if not any(o in ("no-new-privileges", "no-new-privileges:true") for o in opciones):
        anotar("BAJO", "no-new-privileges", "falta security_opt: no-new-privileges:true")

    for clave in ("pid", "ipc"):
        if servicio.get(clave) == "host":
            anotar("ALTO", "espacio-host", f"{clave}: host comparte ese espacio con el servidor")
    red_host = servicio.get("network_mode") == "host"
    if red_host:
        anotar("MEDIO", "red-host", "network_mode: host expone todos los puertos que abra el contenedor, sin aislamiento de red")

    for entrada in [] if red_host else como_lista(servicio.get("ports")):
        ip, publicado, destino = leer_puerto(entrada)
        if es_local(ip):
            continue
        visible = publicado.replace(SIN_RESOLVER, "(variable)")
        if SIN_RESOLVER in ip:
            anotar("BAJO", "puerto-variable", f"el puerto {visible} se publica en una IP que depende de una variable; compruébala")
            continue
        interno = next((PUERTOS_INTERNOS[p] for p in puertos_en(destino) if p in PUERTOS_INTERNOS), None)
        donde = f"en {ip}" if ip not in ("", "0.0.0.0", "::") else "en todas las interfaces"
        if interno:
            anotar("ALTO", "servicio-interno-expuesto", f"publica {interno} (puerto {visible}) {donde}")
        else:
            anotar("MEDIO", "puerto-publicado", f"publica el puerto {visible} {donde}; en Linux, Docker se salta las reglas de ufw")

    for variable, valor in entorno(servicio.get("environment")):
        if valor is None:
            continue
        literal = resolver(valor).strip()
        minusculas = literal.lower()
        if variable.upper() == "POSTGRES_HOST_AUTH_METHOD" and minusculas == "trust":
            anotar("ALTO", "sin-contrasena", "POSTGRES_HOST_AUTH_METHOD=trust deja entrar sin contraseña")
        elif re.search(r"ALLOW_EMPTY_(ROOT_)?PASSWORD$", variable, re.I):
            if minusculas not in ("", "no", "false", "0"):
                anotar("ALTO", "sin-contrasena", f"{variable} permite entrar sin contraseña")
        elif RE_SECRETO.search(variable) and not RE_NO_SECRETO.search(variable):
            if minusculas in BOOLEANOS or SIN_RESOLVER in literal:
                continue
            if minusculas in CLAVES_TIPICAS:
                anotar("ALTO", "clave-tipica", f"{variable} usa una contraseña de ejemplo o muy común")
            else:
                anotar("ALTO", "secreto-en-claro", f"{variable} tiene el valor escrito en el archivo")
        else:
            url = RE_URL_CON_CLAVE.search(literal)
            if url and SIN_RESOLVER not in url.group(1):
                anotar("ALTO", "secreto-en-claro", f"{variable} lleva una contraseña dentro de una URL")

    imagen = servicio.get("image")
    if imagen and "@sha256:" not in str(imagen):
        final = resolver(imagen).rsplit("/", 1)[-1]
        etiqueta = final.partition(":")[2]
        if SIN_RESOLVER not in final and etiqueta in ("", "latest"):
            anotar("BAJO", "imagen-sin-version", f"{resolver(imagen)} no fija versión: una actualización puede cambiarla sin avisar")
    return hallazgos


def revisar_archivo(ruta):
    with open(ruta, encoding="utf-8-sig") as archivo:
        datos = yaml.load(archivo, Loader=Cargador)
    if not isinstance(datos, dict) or not isinstance(datos.get("services"), dict):
        raise ValueError("no tiene una sección services válida")
    hallazgos, avisos = [], []
    if datos.get("include"):
        avisos.append("usa include: revisa también esos archivos")
    for nombre, servicio in datos["services"].items():
        if not isinstance(servicio, dict):
            continue
        if servicio.get("extends"):
            avisos.append(f"{nombre} usa extends: lo heredado no se ha revisado")
        if servicio.get("env_file"):
            avisos.append(f"{nombre} usa env_file: su contenido no se ha leído")
        hallazgos += revisar_servicio(str(nombre), servicio)
    hallazgos.sort(key=lambda h: NIVELES.index(h["nivel"]))
    return {"archivo": str(ruta), "servicios": len(datos["services"]), "hallazgos": hallazgos, "avisos": avisos}


def main(argumentos=None):
    for salida in (sys.stdout, sys.stderr):
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Revisa la seguridad de archivos de Docker Compose.")
    parser.add_argument("archivos", nargs="+")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    opciones = parser.parse_args(argumentos)

    informes, fallo = [], False
    for ruta in opciones.archivos:
        try:
            informes.append(revisar_archivo(ruta))
        except yaml.YAMLError as error:
            # El texto del error puede citar líneas del archivo, así que solo se da la posición.
            marca = getattr(error, "problem_mark", None)
            print(f"{ruta}: YAML no válido" + (f" en la línea {marca.line + 1}" if marca else ""), file=sys.stderr)
            fallo = True
        except (OSError, ValueError) as error:
            print(f"{ruta}: {getattr(error, 'strerror', None) or error}", file=sys.stderr)
            fallo = True

    if opciones.json:
        print(json.dumps(informes, ensure_ascii=False, indent=2))
    else:
        for informe in informes:
            print(f"{informe['archivo']}: servicios: {informe['servicios']}, hallazgos: {len(informe['hallazgos'])}")
            for h in informe["hallazgos"]:
                print(f"  [{h['nivel']}] {h['servicio']}: {h['detalle']} ({h['regla']})")
            for aviso in informe["avisos"]:
                print(f"  Nota: {aviso}")
    if fallo:
        return 2
    return int(any(h["nivel"] in ("CRITICO", "ALTO") for i in informes for h in i["hallazgos"]))


if __name__ == "__main__":
    sys.exit(main())
