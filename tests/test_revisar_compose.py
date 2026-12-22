import contextlib
import io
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
        for extra in ([], ["--json"]):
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

    def test_imagenes(self):
        for imagen, avisa in {"nginx": True, "nginx:latest": True, "nginx:1.27": False, "reg:5000/app": True,
                              "nginx@sha256:abc": False, "nginx:${V}": False, "nginx:${V:-latest}": True}.items():
            with self.subTest(imagen=imagen):
                self.assertEqual(bool(reglas(image=imagen)), avisa)


if __name__ == "__main__":
    unittest.main()
