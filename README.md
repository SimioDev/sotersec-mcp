# sotersec-mcp

Servidor MCP de [SoterSec](https://sotersec.gopenux.com): tu agente de IA (Claude Code, Cursor o cualquier cliente MCP) comprueba vulnerabilidades sin que abras ningún dashboard.

## Herramientas

| Herramienta | Qué hace |
| --- | --- |
| `scan_manifest(path)` | Escanea un manifiesto (`package.json`, `requirements.txt`, lockfiles, `pom.xml`, `build.gradle` o un SBOM CycloneDX/SPDX) y devuelve sus CVEs ordenados por riesgo real (CVSS + EPSS + CISA KEV), con la versión que arregla cada uno. |
| `pr_verdict(base_path, head_path)` | Compara el manifiesto antes y después de un PR de actualización y devuelve `safe`, `review`, `block` o `unknown`, con los CVEs que arregla y los que introduce. |
| `gate_status()` | Estado del gate de CI del proyecto: críticas, altas, medias y bajas sin resolver. |

`unknown` o un escaneo incompleto significan que una fuente de datos no respondió: nunca lo trates como un pase.

## Instalación

Necesitas una API key de proyecto (se crea en la configuración del proyecto en SoterSec).

```bash
claude mcp add sotersec -e SOTERSEC_API_KEY=sstk_... -- uvx sotersec-mcp
```

Configuración JSON equivalente para otros clientes:

```json
{
  "mcpServers": {
    "sotersec": {
      "command": "uvx",
      "args": ["sotersec-mcp"],
      "env": { "SOTERSEC_API_KEY": "sstk_..." }
    }
  }
}
```

Variables de entorno: `SOTERSEC_API_KEY` (obligatoria) y `SOTERSEC_URL` (opcional, por defecto `https://sotersec.gopenux.com`).

## Qué sale de tu máquina

Solo el contenido del manifiesto de dependencias que pides escanear. El servidor **rechaza** cualquier archivo cuyo nombre no sea un manifiesto conocido, y también un enlace simbólico con nombre de manifiesto que apunte a otro archivo, de modo que un agente manipulado no puede usarlo para subir claves u otros archivos.

## Desarrollo

```bash
uv sync
uv run pytest
```
