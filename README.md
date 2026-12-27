# Skills de Claude para homelab

[![Pruebas](https://github.com/Proyectos-Alejandro/claude-skills-homelab/actions/workflows/pruebas.yml/badge.svg)](https://github.com/Proyectos-Alejandro/claude-skills-homelab/actions/workflows/pruebas.yml)

Skills en español para que Claude te ayude a tener un servidor casero más seguro.

**[Read this in English](README.en.md)**

## revisar-compose

Le das tu `docker-compose.yml` y te dice qué arreglar primero, por qué y con qué cambio. Detecta, entre otras cosas:

- Bases de datos y paneles publicados en toda la red
- `docker.sock`, `privileged` y permisos que dan control del servidor
- Discos del servidor pasados al contenedor
- Contraseñas escritas en el archivo o de ejemplo (no las imprime)
- Imágenes sin versión fijada

Claude no cambia nada sin preguntarte.

### Instalar en Claude Code

```
/plugin marketplace add Proyectos-Alejandro/claude-skills-homelab
/plugin install homelab-seguro@claude-skills-homelab
```

Después pregunta algo como *«¿es seguro mi docker-compose?»*. Necesitas Python 3.9 o superior y PyYAML (`python -m pip install pyyaml`).

### Instalar en la app de Claude

Descarga `revisar-compose.zip` de la [última versión](https://github.com/Proyectos-Alejandro/claude-skills-homelab/releases/latest) y súbelo en la sección de skills de los ajustes de Claude.

### Usarlo sin Claude

El script funciona solo y no se conecta a internet:

```bash
python skills/revisar-compose/scripts/revisar_compose.py docker-compose.yml
```

```
docker-compose.yml: servicios: 3, hallazgos: 12
  [CRITICO] portainer: monta /var/run/docker.sock: quien controle el contenedor controla el servidor, aunque esté en solo lectura (socket-docker)
  [ALTO] db: publica PostgreSQL (puerto 5432) en todas las interfaces (servicio-interno-expuesto)
  ...
```

Con `--json` da la salida en JSON y con `--idioma en`, en inglés. Termina con código 1 si hay algo alto o crítico, así que sirve para CI.

## Límites

Es una ayuda, no una auditoría. No lee tus `.env`, no busca vulnerabilidades en las imágenes y no sabe qué puertos abre tu router. En [reglas.md](skills/revisar-compose/references/reglas.md) están todas las reglas, con sus fuentes y excepciones.

## Colaborar

¿Un falso positivo o una regla que falta? Abre una issue con un trozo del compose **sin contraseñas**. Para pasar las pruebas:

```bash
python -m unittest discover -s tests
```

Hecho por [Alejandro Calvo Mateos](https://github.com/Proyectos-Alejandro). Más guías en [Homelab Seguro](https://homelabsegura.tech). Licencia [MIT](LICENSE).
