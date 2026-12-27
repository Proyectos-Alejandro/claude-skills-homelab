import contextlib
import io
import json
import string
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "skills" / "revisar-compose" / "scripts"))
import revisar_compose as rc

EJEMPLOS = Path(__file__).parent / "ejemplos"


def reglas(**servicio):
    servicio.setdefault("security_opt", ["no-new-privileges:true"])
    return [(h["nivel"], h["regla"]) for h in rc.revisar_servicio("s", servicio)]


def ejecutar(*args):
    salida, errores = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores):
        codigo = rc.main([str(a) for a in args])
    return codigo, salida.getvalue(), errores.getvalue()


class Archivos(unittest.TestCase):
    def test_inseguro(self):
        informe = rc.revisar_archivo(EJEMPLOS / "inseguro.yml")
        vistos = {(h["servicio"], h["regla"]) for h in informe["hallazgos"]}
        self.assertLessEqual({
            ("portainer", "privilegiado"), ("portainer", "socket-docker"), ("portainer", "imagen-sin-version"),
            ("portainer", "puerto-publicado"), ("db", "servicio-interno-expuesto"), ("db", "clave-tipica"),
            ("app", "red-host"), ("app", "secreto-en-claro")}, vistos)
        self.assertEqual(sum(h["regla"] == "secreto-en-claro" for h in informe["hallazgos"]), 2)

    def test_seguro_no_da_hallazgos(self):
        self.assertEqual(rc.revisar_archivo(EJEMPLOS / "seguro.yml")["hallazgos"], [])

    def test_nunca_imprime_secretos(self):
        for extra in ([], ["--json"], ["--idioma", "en"]):
            _, salida, errores = ejecutar(EJEMPLOS / "inseguro.yml", *extra)
            for secreto in ("S3creta-larga", "valor-inventado", "changeme"):
                self.assertNotIn(secreto, salida + errores)

    def test_yaml_roto_no_filtra_contenido(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "roto.yml"
            ruta.write_text("services:\n  a:\n    environment:\n      CLAVE: 'supersecreto\n", encoding="utf-8")
            codigo, salida, errores = ejecutar(ruta)
        self.assertEqual(codigo, 2)
        self.assertIn("YAML no válido", errores)
        self.assertNotIn("supersecreto", salida + errores)

    def test_codigos_de_salida(self):
        self.assertEqual(ejecutar(EJEMPLOS / "seguro.yml")[0], 0)
        self.assertEqual(ejecutar(EJEMPLOS / "inseguro.yml")[0], 1)
        self.assertEqual(ejecutar("no-existe.yml")[0], 2)

    def test_etiquetas_y_anclas_de_compose(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "c.yml"
            ruta.write_text("x-base: &base\n  privileged: true\nservices:\n  a:\n    <<: *base\n    ports: !override\n      - 22:22\n",
                            encoding="utf-8")
            hallazgos = rc.revisar_archivo(ruta)["hallazgos"]
        self.assertIn("privilegiado", [h["regla"] for h in hallazgos])
        self.assertTrue(any("puerto 22 " in h["detalle"] for h in hallazgos))


class Idiomas(unittest.TestCase):
    def test_cada_texto_esta_en_los_dos_idiomas_con_los_mismos_datos(self):
        def huecos(texto):
            return sorted(campo for _, campo, _, _ in string.Formatter().parse(texto) if campo)
        self.assertEqual(set(rc.TEXTOS["es"]), set(rc.TEXTOS["en"]))
        for clave, texto in rc.TEXTOS["es"].items():
            with self.subTest(clave=clave):
                self.assertEqual(huecos(texto), huecos(rc.TEXTOS["en"][clave]))
                self.assertNotEqual(texto, rc.TEXTOS["en"][clave])

    def test_mismos_hallazgos_en_los_dos_idiomas(self):
        es, en = (rc.revisar_archivo(EJEMPLOS / "inseguro.yml", idioma)["hallazgos"] for idioma in ("es", "en"))
        self.assertEqual([(h["nivel"], h["servicio"], h["regla"]) for h in es],
                         [(h["nivel"], h["servicio"], h["regla"]) for h in en])

    def test_informe_en_ingles(self):
        for opcion in ("--idioma", "--lang"):
            codigo, salida, _ = ejecutar(EJEMPLOS / "inseguro.yml", opcion, "en")
            self.assertEqual(codigo, 1)
            self.assertIn("[CRITICAL] portainer: mounts /var/run/docker.sock", salida)
            self.assertIn("services: 3, findings: 12", salida)
            for palabra in ("CRITICO", "servicios", "hallazgos", "contraseña", "puerto "):
                self.assertNotIn(palabra, salida)

    def test_por_defecto_en_espanol(self):
        self.assertIn("[CRITICO] portainer: monta /var/run/docker.sock", ejecutar(EJEMPLOS / "inseguro.yml")[1])

    def test_el_json_no_cambia_los_niveles(self):
        informes = json.loads(ejecutar(EJEMPLOS / "inseguro.yml", "--json", "--idioma", "en")[1])
        self.assertEqual(informes[0]["hallazgos"][0]["nivel"], "CRITICO")

    def test_errores_y_avisos_en_ingles(self):
        with tempfile.TemporaryDirectory() as carpeta:
            sin, roto, avisos = (Path(carpeta) / n for n in ("sin.yml", "roto.yml", "avisos.yml"))
            sin.write_text("version: 3\n", encoding="utf-8")
            roto.write_text("services:\n  a: 'x\n", encoding="utf-8")
            avisos.write_text("include: [b.yml]\nservices:\n  a: {extends: b, env_file: .env}\n", encoding="utf-8")
            codigo, salida, errores = ejecutar(sin, roto, avisos, "--idioma", "en")
        self.assertEqual(codigo, 2)
        self.assertIn("has no valid services section", errores)
        self.assertIn("invalid YAML at line", errores)
        self.assertIn("Note: uses include", salida)
        self.assertIn("a uses extends", salida)
        self.assertIn("a uses env_file", salida)


class Puertos(unittest.TestCase):
    def test_formas(self):
        casos = {
            "8080:80": ("", "8080", "80"), "127.0.0.1:8080:80": ("127.0.0.1", "8080", "80"),
            "[::1]:8080:80": ("::1", "8080", "80"), "53:53/udp": ("", "53", "53"), 80: ("", "aleatorio", "80"),
            "127.0.0.1::80": ("127.0.0.1", "", "80"), "${IP:-127.0.0.1}:8080:80": ("127.0.0.1", "8080", "80"),
        }
        for entrada, esperado in casos.items():
            with self.subTest(entrada=entrada):
                self.assertEqual(rc.leer_puerto(entrada), esperado)
        self.assertEqual(rc.leer_puerto({"target": 80, "published": "8080", "host_ip": "127.0.0.1"}),
                         ("127.0.0.1", "8080", "80"))

    def test_base_de_datos_en_un_rango_o_con_otro_puerto(self):
        self.assertEqual(reglas(ports=["15432:5432"]), [("ALTO", "servicio-interno-expuesto")])
        self.assertEqual(reglas(ports=["6370-6380:6370-6380"]), [("ALTO", "servicio-interno-expuesto")])

    def test_tcp_y_udp_no_se_repiten(self):
        self.assertEqual(reglas(ports=["443:443/tcp", "443:443/udp"]), [("MEDIO", "puerto-publicado")])

    def test_ip_en_variable(self):
        self.assertEqual(reglas(ports=["${IP}:8080:80"]), [("BAJO", "puerto-variable")])


class Entorno(unittest.TestCase):
    def test_no_son_secretos(self):
        self.assertEqual(reglas(environment={
            "TOKEN_TTL": 3600, "DB_PASSWORD_FILE": "/run/secrets/x", "SECRET_KEY": None, "API_KEY": "${API_KEY}",
            "KEYBOARD": "es", "PWD_POLICY": "strict", "COMPASS": "x", "DB_URL": "postgres://u:${P}@db/x",
            "WEB": "https://ejemplo.com:8443/a"}), [])

    def test_valor_por_defecto_de_variable_cuenta(self):
        self.assertEqual(reglas(environment=["DB_PASSWORD=${DB_PASSWORD:-admin}"]), [("ALTO", "clave-tipica")])

    def test_acceso_sin_contrasena(self):
        self.assertEqual(reglas(environment={"MYSQL_ALLOW_EMPTY_PASSWORD": "yes"}), [("ALTO", "sin-contrasena")])
        self.assertEqual(reglas(environment={"MYSQL_ALLOW_EMPTY_PASSWORD": False}), [])
        self.assertEqual(reglas(environment={"POSTGRES_HOST_AUTH_METHOD": "trust"}), [("ALTO", "sin-contrasena")])


class Aislamiento(unittest.TestCase):
    def test_montajes(self):
        self.assertEqual(reglas(volumes=["/:/host:ro"]), [("ALTO", "ruta-sensible")])
        self.assertEqual(reglas(volumes=["/etc/localtime:/etc/localtime:ro", "datos:/data", "/srv/fotos:/fotos"]), [])
        self.assertEqual(reglas(volumes=[{"type": "bind", "source": "/run/docker.sock", "target": "/s"}]),
                         [("CRITICO", "socket-docker")])

    def test_capacidades_y_opciones(self):
        self.assertEqual(reglas(cap_add=["CAP_SYS_ADMIN", "NET_ADMIN", "CHOWN"]),
                         [("CRITICO", "capacidad"), ("MEDIO", "capacidad")])
        self.assertIn(("ALTO", "aislamiento"), reglas(security_opt=["seccomp=unconfined", "no-new-privileges"]))
        self.assertIn(("BAJO", "no-new-privileges"), reglas(security_opt=[]))

    def test_discos_del_servidor(self):
        for ruta in ("/dev/sda", "/dev/sda1:/dev/sda1", "/dev/nvme0n1:/dev/disco:r", "/dev/mmcblk0p2", "/dev/vdb",
                     "/dev/md0", "/dev/dm-0", "/dev/mapper/datos", "/dev/disk/by-id/ata-x", "/dev:/dev",
                     "${DISCO:-/dev/sda}", {"source": "/dev/sda", "target": "/dev/xvdc", "permissions": "r"}):
            with self.subTest(ruta=ruta):
                self.assertEqual(reglas(devices=[ruta]), [("ALTO", "disco-servidor")])

    def test_otros_dispositivos_no_avisan(self):
        self.assertEqual(reglas(devices=["/dev/dri:/dev/dri", "/dev/ttyUSB0", "/dev/net/tun", "/dev/sr0", "${DISCO}",
                                         "vendor1.com/device=gpu", {"source": "/dev/snd"}]), [])

    def test_userns_mode(self):
        self.assertEqual(reglas(userns_mode="host"), [("BAJO", "usuarios-host")])
        self.assertEqual(reglas(userns_mode=""), [])

    def test_imagenes(self):
        for imagen, avisa in {"nginx": True, "nginx:latest": True, "nginx:1.27": False, "reg:5000/app": True,
                              "nginx@sha256:abc": False, "nginx:${V}": False, "nginx:${V:-latest}": True}.items():
            with self.subTest(imagen=imagen):
                self.assertEqual(bool(reglas(image=imagen)), avisa)


if __name__ == "__main__":
    unittest.main()
