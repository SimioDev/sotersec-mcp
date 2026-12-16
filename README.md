# sotersec-mcp

> **Proyecto finalizado.** SoterSec se creó para un concurso interno y su servicio público (`sotersec.gopenux.com`) se dio de baja al terminar. Este repositorio queda como referencia del código: el servidor MCP y la barrera de instalación solo funcionan si apuntas `SOTERSEC_URL` a tu propia instancia del backend. Sin ella, `sotersec-guard` deja pasar las instalaciones y el servidor MCP devuelve un error de conexión.

Servidor MCP y barrera de instalación de [SoterSec](https://sotersec.gopenux.com): tu agente de IA (Claude Code, Cursor o cualquier cliente MCP) comprueba cada paquete **antes** de instalarlo y cada PR de actualización antes de mergearlo, sin que abras ningún dashboard.

Los agentes inventan nombres de paquetes, eligen versiones con CVEs y añaden releases de hace unas horas. Detectar CVEs ya es gratis en cualquier parte; esto cubre lo que un escáner no ve: el paquete que no existe, el malware, la versión demasiado reciente y el PR que arregla menos de lo que introduce.

## Herramientas

| Herramienta | Qué hace |
| --- | --- |
| `check_package(ecosystem, name, version)` | Antes de instalar un paquete: comprueba que existe en el registro (un nombre inventado falla), cuándo se publicó la versión, si está deprecado, y si tiene malware conocido o CVEs críticos. Devuelve `safe`, `review`, `block` o `unknown`. |
| `check_packages(packages)` | Lo mismo para hasta 20 paquetes en una llamada (`npm:left-pad@1.3.0`, `pip:requests`). |
| `scan_manifest(path)` | Escanea un manifiesto (`package.json`, `requirements.txt`, lockfiles, `pom.xml`, `build.gradle` o un SBOM CycloneDX/SPDX) y devuelve sus CVEs ordenados por riesgo real (CVSS + EPSS + CISA KEV), con la versión que arregla cada uno. |
| `pr_verdict(base_path, head_path)` | Compara el manifiesto antes y después de un PR de actualización y devuelve `safe`, `review`, `block` o `unknown`, con los CVEs que arregla y los que introduce. |
| `gate_status()` | Estado del gate de CI del proyecto: críticas, altas, medias y bajas sin resolver. |

`unknown` o un escaneo incompleto significan que una fuente de datos no respondió: nunca lo trates como un pase.

## Instalación

Necesitas una API key de proyecto (se crea en la configuración del proyecto en SoterSec).

```bash
claude mcp add sotersec -e SOTERSEC_API_KEY=sstk_... -- \
  uvx sotersec-mcp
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

## Barrera para Claude Code (recomendada)

Una herramienta MCP depende de que el modelo se acuerde de llamarla. El hook `sotersec-guard` no: se ejecuta antes de cada comando de shell, detecta `npm install`, `pnpm add`, `yarn add`, `bun add`, `pip install` y `uv add`, y **bloquea la instalación** si el paquete no existe, es malware conocido o tiene un CVE crítico. Si el veredicto es `review` deja pasar el comando y avisa.

Añade esto a `.claude/settings.json` de tu proyecto:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "uvx --from sotersec-mcp sotersec-guard"
          }
        ]
      }
    ]
  }
}
```

Con `SOTERSEC_API_KEY` en tu entorno. Si no hay clave, no hay conexión o se alcanza el límite del plan, el hook **no bloquea nada** y solo avisa: una ayuda de seguridad que puede dejarte sin trabajar acaba desinstalada. Los comandos que instalan desde un lockfile, un `requirements.txt`, una ruta o una URL no se evalúan, porque no nombran un paquete del registro.

## Planes

Community incluye 1 clave de API activa y 100 llamadas al mes (cada comprobación cuenta una). Pro y Enterprise no tienen tope.

Variables de entorno: `SOTERSEC_API_KEY` (obligatoria) y `SOTERSEC_URL` (opcional, por defecto `https://sotersec.gopenux.com`).

## Qué sale de tu máquina

Solo el contenido del manifiesto de dependencias que pides escanear. El servidor **rechaza** cualquier archivo cuyo nombre no sea un manifiesto conocido, y también un enlace simbólico con nombre de manifiesto que apunte a otro archivo, de modo que un agente manipulado no puede usarlo para subir claves u otros archivos.

## Desarrollo

```bash
uv sync
uv run pytest
```
