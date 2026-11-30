# Pepe AV

Analizador de archivos para Windows 11. Le pasas un archivo o una carpeta y te dice si por dentro hay algo raro.
No escanea toda la PC, no vigila en tiempo real y **no reemplaza a Windows Defender**: es una segunda y tercera
opinión sobre lo que le pasas. **Nunca ejecuta** lo que analiza.

## Cómo funciona

Cada archivo pasa por tres filtros y se detiene en el primero que logra un veredicto seguro:

1. **Local** (sin internet): tipo real, ejecutables, scripts, documentos, comprimidos, reglas YARA, lista de hashes y firma digital.
2. **IA** (Gemini por defecto): una segunda opinión sobre el informe técnico. Nunca recibe el archivo.
3. **VirusTotal**: el juez final. Primero consulta por hash; si no lo conoce, **te pregunta** antes de subir nada.

Veredicto final: `LIMPIO`, `SOSPECHOSO`, `PELIGROSO` o `SIN CONFIRMAR` (nunca se inventa un limpio).

## Programa para usar con doble clic (.exe)

En el escritorio hay una carpeta **Pepe AV** (y su acceso directo **Pepe AV.lnk**): doble clic en `Pepe AV.exe` abre la
ventana. `pepeav-consola.exe`, en la misma carpeta, es la versión de consola. No hace falta tener Python instalado para
usarlos. Usan las claves (`.env`), la cuota de VirusTotal, los informes y la cuarentena de la carpeta del proyecto
(`pepeav_home.txt` apunta a ella). Para volver a generarlos después de cambiar el código:

```powershell
.\.venv\Scripts\python.exe packaging\build.py --destino "$([Environment]::GetFolderPath('Desktop'))"
```

## Ventana (arrastrar y soltar)

```powershell
.\.venv\Scripts\pythonw.exe pepeav_gui.pyw
```

(o `python -m pepeav --ventana`). Arrastra archivos o carpetas a la ventana, o usa los botones. Los resultados salen
ordenados de lo peor a lo mejor, con el detalle de cada archivo (los tres filtros lado a lado), y desde ahí puedes
abrir el informe HTML, mover un archivo PELIGROSO a cuarentena (reversible) o restaurarlo. Si VirusTotal no conoce un
archivo, la ventana **te pregunta** antes de subirlo; sin respuesta, no se sube.

## Clic derecho en el Explorador

```powershell
.\.venv\Scripts\python.exe -m pepeav --instalar-menu     # añade «Analizar con Pepe AV»
.\.venv\Scripts\python.exe -m pepeav --quitar-menu       # lo quita (solo borra lo suyo)
.\.venv\Scripts\python.exe -m pepeav --estado-menu
```

Se instala solo para tu usuario (sin administrador) y no cambia ningún ajuste de Windows. **En Windows 11** el menú
nuevo no admite opciones de programas sueltos: aparece en **«Mostrar más opciones»** (o con **Mayús + clic derecho**).
Solo aparece con un archivo o carpeta seleccionados; para varios, arrástralos a la ventana. También se puede
instalar y quitar con el botón de la propia ventana.

## Uso en la consola

```powershell
.\.venv\Scripts\python.exe -m pepeav "C:\ruta\a\una\carpeta"
```

Opciones útiles:

| Opción | Qué hace |
|---|---|
| `--detalle` | muestra el detalle de cada archivo |
| `--todos` | no resume la consola cuando hay muchos archivos |
| `--abrir` | abre el informe HTML al terminar (se guarda siempre en `reports/`; `--sin-html` lo omite) |
| `--sin-ia`, `--sin-vt`, `--sin-firmas` | apaga el filtro 2, el filtro 3 o la validación de firmas |
| `--max-ia N`, `--max-vt N` | topes de consultas por corrida (por defecto 30 y 10) |
| `--procesos N` | análisis en paralelo (automático por defecto; `1` = sin paralelismo) |
| `--max-archivos N` | tope de archivos por corrida (por defecto 5000) |
| `--proveedor`, `--modelo`, `--ia-url` | cambiar de IA (gemini, openai-compatible como Groq, anthropic) |
| `--cuarentena` | ofrece mover los PELIGROSOS a `quarantine/` (no borra; pide confirmación) |
| `--cuarentena-lista`, `--restaurar ID` | ver lo aislado / devolverlo a su lugar |
| `--refrescar-vt` | ignorar la caché de VirusTotal |

## Claves (nunca en el chat ni en el código)

Copia `.env.example` a `.env` y completa:

- `GEMINI_API_KEY` — gratis en <https://aistudio.google.com>.
- `VT_API_KEY` — gratis al registrarte en <https://www.virustotal.com> (4 consultas por minuto, 500 al día, solo uso no comercial).

También valen como variables de entorno de Windows. Sin claves el programa sigue funcionando: los archivos que
solo se podían confirmar con la IA o VirusTotal quedan como `SIN CONFIRMAR`.

## Qué escribe en disco

Solo en su propia carpeta: `reports/` (informes), `data/cache/` y `data/quota.json` (cachés y contador de cuota) y
`quarantine/` (solo si usas `--cuarentena`). Nunca modifica ni borra tus archivos.

## Pruebas

```powershell
.\.venv\Scripts\python.exe -m pytest                 # todo (las pruebas con APIs reales se omiten sin claves)
.\.venv\Scripts\python.exe -m pytest -m "not real_ai and not real_vt"
```

El plan completo y las decisiones de diseño están en `PLAN.md`.
