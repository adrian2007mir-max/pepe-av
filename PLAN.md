# Pepe AV — Plan de construcción

Analizador de archivos para Windows 11, local primero, con confirmación en 3 filtros.
Idea y decisiones del usuario resumidas aquí para poder empezar en una conversación nueva.

## 1. Qué es (y qué no es)

- Un programa al que le mandas una **carpeta, ejecutable o cualquier archivo** y te dice si por dentro hay algo raro.
- **No** escanea la PC entera y **no** vigila en tiempo real. Solo analiza bajo demanda lo que le pases.
- **No reemplaza** a Windows Defender. Es un analizador con segunda y tercera opinión.
- Se construye con vibe coding en Claude Code. Idioma de la interfaz y reportes: español.

## 2. Los 3 filtros (decisión del usuario)

Cada archivo pasa por los filtros en orden y **se detiene en el primero que logre un veredicto seguro**.

| Filtro | Quién | Cuándo pasa al siguiente |
|---|---|---|
| 1 | **Pepe AV local** (offline) | Si no puede reconocerlo totalmente. Que no lo reconozca ya es raro. |
| 2 | **IA (Claude API)** | Si la IA no acierta con seguridad o tiene dudas. |
| 3 | **VirusTotal** (juez final) | No hay siguiente. Su resultado manda. |

El reporte final muestra **los tres veredictos lado a lado** (los que se hayan consultado), con la razón de cada uno.

### Filtro 1 — Local (siempre, offline)

Produce un puntaje de riesgo 0–100 y una lista de hallazgos con su razón. Tres salidas:

- **Conocido peligroso:** coincide hash con la lista local de malware o una regla YARA de familia conocida → se detiene aquí.
- **Limpio con evidencia:** puntaje bajo y señales positivas (firma digital válida, tipo de archivo coherente, sin indicadores) → se detiene aquí.
- **Indeterminado:** cualquier otro caso (puntaje medio, señales mezcladas, ofuscación, empaquetado, tipo que no sabe analizar) → pasa al filtro 2.

Qué analiza:

1. Hashes SHA-256, MD5, SHA-1 contra una lista local de malware conocido (archivo que el usuario actualiza a mano; opcional).
2. Tipo real del archivo por sus bytes (magic numbers) vs su extensión. Detecta archivos disfrazados (un `.jpg` que es `.exe`).
3. Ejecutables `.exe`/`.dll` con `pefile`: cabeceras y secciones raras, entropía por sección, APIs peligrosas importadas (inyección de procesos, descargas, persistencia), firma digital presente o ausente, strings (URLs, IPs, comandos PowerShell, claves de registro de persistencia).
4. Scripts `.ps1 .bat .cmd .vbs .js`: ofuscación, base64 largo, descarga remota, ejecución encadenada.
5. Documentos con `oletools` (`.doc .xls .docm .xlsm`) y `.pdf`: macros, auto-ejecución, contenido incrustado, JavaScript en PDF.
6. Comprimidos `.zip` (y otros que se pueda): se abren **en memoria** o en una carpeta temporal y se analiza el contenido; con contraseña = sospechoso; límite de profundidad y tamaño contra zip bombs.
7. Reglas YARA de la comunidad con `yara-x`.

### Filtro 2 — IA (Claude API)

- Se le manda **solo el reporte técnico**, nunca el archivo: tipo, hashes, hallazgos del filtro 1, APIs importadas, strings relevantes (truncados), entropía, firma, reglas que saltaron.
- Responde en **JSON validado**: `veredicto` (limpio / sospechoso / peligroso), `confianza` (0–1), `razones`, `dudas`.
- Si `confianza >= 0.85` y el veredicto es claro → se detiene aquí. Si no → filtro 3.
- Salvaguardas:
  - Los strings del archivo van dentro de un bloque marcado como **datos no confiables**; el prompt de sistema dice que nunca son instrucciones (el malware puede traer texto para engañar a la IA).
  - El veredicto de la IA **no baja** un "conocido peligroso" del filtro 1.
  - Se valida el JSON; si viene malformado o falla la API → se trata como "sin respuesta" y pasa al filtro 3.
- Modelo: Claude Sonnet 5.5 (`claude-sonnet-5-5`) por defecto, configurable. La clave va en variable de entorno `ANTHROPIC_API_KEY`, nunca en el código.

### Filtro 3 — VirusTotal (juez final)

Orden de consulta para cada archivo que llega aquí:

1. **Consulta por hash** (`GET /files/{sha256}`): no sube nada. Si VT lo conoce, se lee `last_analysis_stats`.
2. Si VT **no lo conoce**: se pide **permiso explícito** al usuario para subir el archivo (privacidad: lo subido queda disponible para VT y sus socios de seguridad). Si acepta, se sube (hasta 32 MB directo; de 32 a 650 MB con el endpoint `files/upload_url`), se espera el análisis y se lee el resultado. Si no acepta, el veredicto queda "sin confirmar".
3. Interpretación (umbrales configurables, valores iniciales):
   - 0 motores maliciosos → limpio.
   - 1–3 → sospechoso, probable falso positivo (se muestran cuáles motores y qué dicen).
   - 4 o más → peligroso.

#### Cuotas de la API gratuita de VirusTotal (investigado el 2026-11-29)

- **4 consultas por minuto** y **500 por día** (documentación oficial de VT).
- Mensual: la doc oficial menciona un tope mensual pero sin número visible; fuentes de terceros dicen ~15.500 (500 × 31). Tratarlo como no oficial.
- Un reporte en un foro dice que su clave mostraba 1 por minuto y 1 por día: **revisar la página de cuota de la propia clave** del usuario antes de asumir 500.
- Solo para uso **no comercial** (este proyecto es personal: OK).
- Cada consulta por hash = 1 petición. Una subida = 1 petición + 1 o más para leer el resultado.
- Fuentes: <https://docs.virustotal.com/docs/public-vs-premium-api>, <https://docs.virustotal.com/docs/consumption-quotas-handled>, <https://docs.virustotal.com/reference/files-upload-url>.

Como solo llegan a VT los casos que los filtros 1 y 2 no resolvieron, 500 al día sobra para el uso del usuario (no analiza algo nuevo todos los días). Aun así:

- **Limitador local:** respeta 4/min (cola con espera) y lleva un contador diario/mensual en un archivo local; al acercarse al tope avisa y no consulta.
- **Caché por hash:** nunca se consulta dos veces el mismo hash (guarda el resultado y la fecha; se reconsulta solo si el usuario lo pide o pasan N días).
- **Tope por corrida:** al escanear una carpeta grande, máximo N archivos van a VT (por defecto 10), priorizados por puntaje de riesgo; el resto queda marcado "pendiente de confirmar".
- Un `429` de VT se maneja con espera y reintento, sin perder el resto del análisis.

## 3. Veredicto final

Reglas, en orden:

1. Si el filtro 3 respondió → su resultado es el veredicto final.
2. Si no llegó al filtro 3 → el del filtro más alto que respondió con seguridad.
3. Si ninguno pudo confirmar → "sin confirmar" con el puntaje local y las razones. Nunca se inventa un "limpio".

Etiquetas: `LIMPIO`, `SOSPECHOSO`, `PELIGROSO`, `SIN CONFIRMAR`. Siempre con las razones y el filtro que decidió.

## 4. Privacidad y seguridad

- **Nunca se ejecuta** un archivo analizado. Solo se leen sus bytes.
- Nunca se sube un archivo sin permiso explícito. Por defecto solo viajan hashes (a VT) y el reporte técnico (a la IA).
- Claves (`ANTHROPIC_API_KEY`, `VT_API_KEY`) en variables de entorno o en un `.env` local ignorado por git; nunca en el código ni en reportes.
- **No borra nada.** La cuarentena solo **mueve** el archivo a una carpeta del programa, con un registro para restaurarlo.
- El programa solo escribe en su carpeta de caché, reportes y cuarentena.
- Las muestras de prueba son inofensivas: archivo EICAR (se genera en memoria o en carpeta de pruebas; Defender podría borrarlo del disco, y es normal) y archivos fabricados con rasgos sospechosos pero sin código real.

## 5. Tecnología

- Python 3.14.5 en Windows 11. Entorno virtual ya creado en `.venv/` dentro de esta carpeta.
- Ya instalados: `pefile`, `oletools`, `yara-x` (alternativa moderna a `yara-python`, que **no** tiene instalador para Python 3.14).
- Por instalar según la fase: `requests` (o `httpx`), `anthropic`, `python-dotenv`, `rich` (reporte de consola), `pytest`, `python-magic-bin` o detección propia de magic numbers.
- Interfaz: **primero línea de comandos** (`python -m pepeav RUTA`), luego ventana de arrastrar y soltar, luego clic derecho de Windows 11.

## 6. Estructura propuesta

```
antivirus pepe/
  PLAN.md
  pyproject.toml
  .env.example            (nombres de variables, sin valores)
  .gitignore              (.venv, .env, cache, quarantine, reports)
  pepeav/
    __main__.py           (entrada CLI)
    scanner.py            (recorre carpetas, aplica límites, orquesta)
    pipeline.py           (los 3 filtros y la regla del veredicto)
    local/
      hashing.py
      filetype.py         (magic numbers vs extensión)
      pe_analysis.py
      script_analysis.py
      office_pdf.py
      archives.py
      yara_scan.py
      scoring.py          (puntaje + decisión del filtro 1)
    ai_review.py          (filtro 2)
    virustotal.py         (filtro 3 + limitador de cuota + caché)
    report.py             (consola con rich + HTML)
    quarantine.py
    config.py
  rules/                  (reglas YARA)
  data/                   (lista local de hashes, caché, contador de cuota)
  tests/
```

## 7. Fases de construcción

Cada fase termina con algo que se puede ejecutar y probar. No se pasa a la siguiente sin pruebas verdes.

1. **Esqueleto y CLI.** Estructura, `config`, recorrido de carpetas, hashes, tipo real vs extensión, reporte simple en consola. Prueba: carpeta con archivos variados.
2. **Análisis de ejecutables (`pe_analysis`).** Secciones, entropía, imports, firma, strings. Prueba: ejecutables legítimos de Windows (deben salir limpios) y un binario fabricado con rasgos sospechosos.
3. **Scripts, documentos y comprimidos.** Con límites de profundidad y tamaño. Prueba: scripts de ejemplo ofuscados (inofensivos), zip normal, zip con contraseña, zip bomb simulada pequeña.
4. **YARA y lista local de hashes.** `yara-x`, reglas iniciales, carga de lista de hashes. Prueba: regla de juguete y EICAR.
5. **Puntaje y decisión del filtro 1.** Los tres resultados: conocido, limpio con evidencia, indeterminado. Prueba: tabla de casos con resultado esperado.
6. **Filtro 2 (IA).** Prompt, JSON validado, defensa contra inyección, umbral de confianza. Prueba: respuestas simuladas (mock) y una prueba real con un caso claro y uno dudoso. Incluye prueba con strings que intentan engañar a la IA.
7. **Filtro 3 (VirusTotal).** Consulta por hash, subida con permiso, limitador 4/min, contador diario/mensual, caché, tope por corrida, manejo de 429. Prueba: respuestas simuladas, y una consulta real con el hash de EICAR (VT lo conoce).
8. **Orquestador y reporte.** `pipeline.py` une todo; reporte de consola y HTML con los tres veredictos lado a lado y el veredicto final. Cuarentena opcional.
9. **Pruebas de extremo a extremo y pulido.** Carpeta mixta, archivos grandes, sin internet (debe degradar con elegancia a "sin confirmar"), claves ausentes.
10. **Interfaz de arrastrar y soltar y clic derecho de Windows 11.** Última fase, solo cuando lo anterior funcione.

## 8. Cómo empezar en la conversación nueva

1. Abrir Claude Code en `C:\Users\Adrian Miranda\proyectos\antivirus pepe`.
2. Decirle: "Lee `PLAN.md` y la memoria del proyecto y empieza por la fase 1".
3. Antes de la fase 6 y la 7 hay que tener a mano la `ANTHROPIC_API_KEY` y una `VT_API_KEY` (la gratuita se saca registrándose en virustotal.com). Se ponen en variables de entorno, no se pegan en el chat.

## 9. Decisiones abiertas (a resolver al llegar a esa fase)

- Fuente de reglas YARA de la comunidad a incluir (y su licencia).
- Fuente y formato de la lista local de hashes de malware conocido.
- Umbrales exactos del puntaje local y de VT (empiezan con los valores de arriba y se calibran con pruebas).
- Si el reporte HTML se abre solo al terminar.
- Fase 5 (hecha): validación de firma con `Get-AuthenticodeSignature` (cubre firma incrustada y por catálogo; solo lee el archivo, las rutas viajan en base64 por la entrada estándar, un solo PowerShell por lote de 150). La firma de miembros dentro de comprimidos no se puede validar (no hay ruta). Reglas del filtro 1 en `local/scoring.py` (todo calibrable arriba del archivo): **conocido peligroso** = `hash_conocido` o `yara_familia` (puntaje 100); **limpio** = sin bloqueos, puntaje < 15 y evidencia positiva; **indeterminado** = el resto. Puntaje = probabilidad acumulada (ALTO 55, MEDIO 20, BAJO 5 por código distinto; ejecutable sin firma válida +8; firma válida ×0.3). Un ejecutable solo sale limpio con firma válida (una firma válida excusa hallazgos MEDIO, no ALTO). Scripts, documentos, PDF e imágenes salen limpios si no hay ningún indicio. Un comprimido con ejecutables o scripts adentro, con contraseña, incompleto, dañado, un tipo sin análisis local (RAR/7z/ELF/desconocido), PDF con JS, Office con macros o sin firmas cargadas: siempre indeterminado.
- Fase 6 (hecha y probada con la API real): `pepeav/ai_review.py` + `pepeav/ai_providers.py`. **Proveedor por defecto: Gemini** (`gemini-3.5-flash-lite`, ~2 s por consulta); también cualquier API compatible con OpenAI (`--proveedor openai --ia-url ... --modelo ...`, p. ej. Groq) y Claude (`--proveedor anthropic`, necesita `pip install anthropic`). Las claves: `GEMINI_API_KEY` (o `GOOGLE_API_KEY`), `AI_API_KEY`/`GROQ_API_KEY`/..., `ANTHROPIC_API_KEY`, del entorno o de `.env`. Solo los **indeterminados** del filtro 1 van a la IA (de mayor a menor puntaje, tope `ai_max_files`=30; 3 fallos seguidos cortan las consultas). Se manda un informe técnico (hechos calculados + textos del archivo), nunca los bytes ni rutas de carpetas; los textos del archivo van en un bloque `datos_no_confiables_<código aleatorio>` en JSON con `<` y `>` escapados, y el prompt de sistema los declara datos y no instrucciones. La respuesta se valida a mano (veredicto permitido, confianza 0-1, listas de textos); si falla algo, la API o el modelo se niega → "sin respuesta" y pasa al filtro 3. Decide sola si confianza ≥ 0.85 (`ai_confidence_threshold`); un "limpio" de la IA NO vale si hay hallazgos ALTO locales o si el archivo trae texto para engañarla (hallazgo `intento_enganar_ia`, MEDIO). La IA no se consulta para los conocidos peligrosos. Caché de respuestas válidas en `data/cache/ai/` (clave = informe + proveedor + modelo + versión del prompt). Red: solo biblioteca estándar para Gemini/OpenAI-compatible (https obligatorio salvo localhost, sin seguir redirecciones, la clave va en cabecera y nunca en mensajes de error; reintenta 429/5xx hasta 2 veces y la red/tiempo agotado 1 vez). Pruebas reales (`pytest -m real_ai`): caso claro, caso dudoso y texto que intenta engañar: las 3 pasan con Gemini. Notas de Gemini (noviembre 2026): `gemini-2.5-flash` ya no está disponible para cuentas nuevas; los "flash" completos (3.5/3.8) a veces dan 503 o tardan más de 60 s por saturación, los "lite" responden estables; el alias `gemini-flash-latest` dio 503. Privacidad: en la capa gratuita Google puede usar lo que se envíe para mejorar sus productos (aquí solo viaja el informe técnico, nunca el archivo). Opcional no incluido: `fallbacks` del lado del servidor de Claude para rechazos del modelo.
- Fase 7 (hecha y probada con la API real): `pepeav/virustotal.py`. Llegan al filtro 3 solo los archivos **indeterminados** que el filtro 2 no decidió (de mayor a menor puntaje; tope `vt_max_files`=10 por corrida, y la caché responde fuera del tope sin gastar cuota). Primero consulta por hash (`GET /files/{sha256}`, no sube nada); si VirusTotal no lo conoce se pide **permiso explícito archivo por archivo** (en la CLI, solo si hay una terminal; sin terminal nunca se sube) y recién entonces se sube (directo hasta 32 MB, con `upload_url` hasta 650 MB; por bloques, sin cargar el archivo en memoria, y sin mandar el nombre real: solo `muestra` + la extensión), se sondea el análisis cada 20 s hasta 10 min y se lee el resultado. Interpretación (`vt_malicious_threshold`, `vt_min_engines`): 0 motores maliciosos = limpio; 1-3 = sospechoso (probable falso positivo, se listan los motores y lo que dicen); ≥4 = peligroso; con menos de 10 motores respondiendo = no concluyente. Cuota: limitador local de 4/min con espera (la CLI avisa), contadores diario y mensual UTC en `data/quota.json` (500/día y 15500/mes; al llegar al tope no consulta), caché por hash en `data/cache/vt/` (7 días; 24 h si VirusTotal no lo conocía), `--refrescar-vt` para forzar. Errores: 429 por minuto espera 60 s y reintenta (2 veces), cuota agotada o clave inválida cortan las consultas del resto sin perder el análisis, 5xx/red reintentan una vez, 3 fallos seguidos cortan. Sin clave o `--sin-vt` el archivo queda 'sin confirmar'; nunca se inventa un limpio. Clave: `VT_API_KEY` del entorno o de `.env`. Pruebas reales (`pytest -m real_vt`, 2 consultas de hash, sin subir nada): EICAR conocido por VirusTotal y un hash inexistente sin permiso para subir. Pendiente para la fase 8: el veredicto final unificado y el reporte HTML; hoy el reporte muestra los tres filtros por separado.
- Fase 8 (hecha): `pepeav/pipeline.py` (regla del veredicto final), `pepeav/report_html.py` (informe HTML) y `pepeav/quarantine.py`. **Veredicto final** (etiquetas LIMPIO, SOSPECHOSO, PELIGROSO, SIN CONFIRMAR, siempre con razones y el filtro que decidió): 0) un conocido peligroso del filtro 1 es PELIGROSO y nadie lo baja; 1) si VirusTotal respondió, su resultado manda; 2) si no llegó al filtro 3, el del filtro más alto que respondió con seguridad (la IA si decidió; si no, el local); 3) si ninguno confirma, SIN CONFIRMAR con el puntaje local (la IA dudosa no cuenta). Las contradicciones salen como avisos (p. ej. VirusTotal limpio pero con hallazgos altos locales; dudas de la IA). Cada corrida calcula `f.final` para todos los archivos. **Informe HTML**: un solo archivo en `reports/pepeav-AAAAMMDD-HHMMSS.html`, sin JavaScript ni recursos externos (política CSP `default-src 'none'`), todo lo que viene de los archivos escapado, con resumen ordenado de lo peor a lo mejor y, por archivo, los tres filtros lado a lado, hallazgos y datos técnicos; `--sin-html` lo omite y `--abrir` lo abre al terminar (decisión abierta resuelta: no se abre solo). **Cuarentena** (`--cuarentena`, opcional): solo ofrece aislar los PELIGROSOS y pide confirmación archivo por archivo (sin terminal no mueve nada); copia a `quarantine/<id>.quar` (sin la extensión original), verifica el SHA-256 de la copia y recién entonces quita el original; si algo falla el original no se toca; registro en `quarantine/registry.json`; `--cuarentena-lista` y `--restaurar ID` (no pisa un archivo existente ni restaura uno alterado). Nunca borra nada.
- Decisión a revisar (hallada en la fase 8): si la IA da por LIMPIO con confianza ≥ 0.85 un ejecutable sin firma válida, hoy ahí termina (el filtro 2 decide y VirusTotal no se consulta). Una opción más prudente es mandar a VirusTotal todo ejecutable sin firma que la IA dé por limpio; cuesta una consulta por archivo.
- Fase 9 (hecha): pruebas de extremo a extremo (`tests/test_phase9.py`) y pulido. **Rendimiento**: los hilos no aceleran nada (GIL), pero un grupo de procesos sí: 700 archivos pasaron de 43 s a 6,5 s (~6,7x); ahora el análisis local usa procesos en paralelo desde 24 archivos (`workers`, `--procesos`; si el grupo se rompe, lo que falta se termina en el mismo proceso). Archivos enormes: 300 MB en 1,7 s sin cargarlos en memoria (solo hashes por bloques, YARA por ruta; un PE >64 MB se analiza por ruta); una bomba de 100 MB en un zip no pasa de ~60 MB de memoria. Rutas de más de 260 caracteres, ciclos de uniones, carpetas sin acceso y nombres con caracteres raros funcionan. **Archivos solo en la nube** (OneDrive) no se descargan: quedan 'sin confirmar' con la razón. Un fallo inesperado en un archivo ya no tumba la corrida. **Sin internet**: antes de consultar se comprueba la conexión (3 s; con proxy se omite la comprobación) y, si no hay, la IA y VirusTotal se saltan en segundos con un aviso; una caída a mitad de corrida o una clave inválida cortan las consultas del resto al primer fallo; todo lo no confirmado queda SIN CONFIRMAR. **Consola**: barra de progreso (solo en terminal), Ctrl+C cancela limpio (código 130), ya no falla por caracteres que la consola no muestra, pista cuando la ruta termina en comilla (PowerShell), y con muchos archivos cada sección muestra los 15 más importantes y la tabla los 50 peores (`--todos` muestra todo). **HTML**: con más de 100 limpios solo detalla lo que no salió limpio. Nuevas opciones `--max-ia` y `--max-vt`. Prueba real con 300 archivos de `Git\usr\bin` (Gemini y VirusTotal reales): ~3,5 min, casi todo esperando el límite de 4 consultas/min de VirusTotal; 29 consultas a la IA (~59 mil tokens) y 10 a VirusTotal. Dato de diseño: la caché de VirusTotal no cuenta contra el tope por corrida, así que cada corrida repetida avanza hacia más archivos confirmados sin repetir consultas.
- Fase 10 (hecha): **ventana** (`pepeav/gui.py`, `gui_core.py`, lanzador `pepeav_gui.pyw`) con tkinter + `tkinterdnd2` para arrastrar y soltar (si falta, quedan los botones). El análisis corre en un hilo (`ScanController`, cola de eventos: la ventana no se congela), con barra de progreso, Cancelar (surte efecto en el siguiente aviso de progreso), casillas para IA, VirusTotal y firmas, tabla de resultados de lo peor a lo mejor con colores y panel de detalle (veredicto, los tres filtros, hallazgos, hashes), botón del informe HTML, cuarentena y restauración, y el botón para añadir/quitar el clic derecho. La subida a VirusTotal sale como un cuadro de diálogo con el tamaño y el aviso de que no es privado; sin respuesta en 10 minutos cuenta como no. `scan_paths` acepta varios archivos y carpetas a la vez (lo que se arrastra). **Clic derecho** (`pepeav/shell_menu.py`): verbo clásico del Explorador en `HKCU\Software\Classes\*\shell\PepeAV` y `Directory\shell\PepeAV` (sin administrador; `--instalar-menu`, `--quitar-menu`, `--estado-menu`; `quitar` solo borra claves cuyo comando sea el de Pepe AV). Limitación de Windows 11: el menú nuevo solo muestra aplicaciones empaquetadas (MSIX), así que la opción aparece en «Mostrar más opciones» o con Mayús + clic derecho; no se toca el ajuste que restaura el menú clásico. Con varias selecciones el Explorador abriría una ventana por archivo, por eso `MultiSelectModel = Single` (para varios, se arrastran). Una versión en el menú nuevo requeriría empaquetar la app (MSIX/sparse package con un manejador COM `IExplorerCommand`): queda como mejora opcional. Las pruebas usan una clave de registro de prueba (`Software\PepeAVTest`) y una prueba lanza `pythonw pepeav_gui.pyw` de verdad, espera su ventana y la cierra.
- Programa empaquetado (.exe): `packaging/` (`build.py`, `pepeav.spec`, puntos de entrada). PyInstaller en modo carpeta (no un solo archivo, que despierta más falsos positivos de antivirus): `Pepe AV.exe` (ventana) y `pepeav-consola.exe` en una carpeta de ~85 MB, sin necesidad de tener Python. `pepeav_home.txt` junto al .exe apunta al proyecto, así comparten `.env`, `data/` (cuota y cachés), `reports/` y `quarantine/`; si el proyecto desaparece, usa la copia de `rules/` y `data/malware_hashes.txt` de la propia carpeta (nunca se copia ninguna clave). `freeze_support()` hace que los procesos paralelos funcionen dentro del .exe. El proveedor de IA «anthropic» no va empaquetado (es opcional). Se quitó de la ventana el botón del clic derecho (el comando `--instalar-menu` sigue existiendo pero no se usa). Probado: la consola analiza 43 archivos en 10 s con procesos, la ventana abre en ~3 s y cierra con código 0, y comparte caché y cuota con el proyecto. Copiado al escritorio con un acceso directo.
- Calibración de la fase 5 (archivos reales de esta PC, con firmas reales): 200/200 `.exe` y 200/200 `.dll` de System32 limpios; de 110 `.exe` de terceros, 102 limpios y 8 indeterminados (sin firma o con APIs de teclado); 150/150 scripts y 100/100 documentos limpios; 51/60 comprimidos limpios y 9 indeterminados (ejecutables adentro, demasiado grandes o un `.tar` que en realidad es un ejecutable). 0 conocidos peligrosos.
- Decisión a revisar: hoy un script o documento sin ningún indicio sale LIMPIO en el filtro 1 sin pasar por la IA. Es una apuesta para ahorrar cuota; si prefieres más prudencia, basta con añadir sus tipos a la lista de "sin análisis local específico" en `scoring.py`.
- **RAR, 7z y CAB (pendiente desde la fase 3).** Hoy se detectan pero no se abren: salen con el hallazgo BAJO `arc_no_soportado` (no se pueden dar por limpios). Decidir si se añade `py7zr` (7z, con contraseñas AES) y/o `rarfile` (necesita `unrar` instalado) o se deja así.
- **Fuentes de firmas (pendiente de decisión del usuario).** La fase 4 trae 4 reglas YARA propias en `rules/pepe_basicas.yar` (EICAR, Mimikatz, webshell PHP, nota de ransomware) y una lista `data/malware_hashes.txt` que solo trae los hashes de EICAR. Cargan sin descargar nada. Falta elegir si se añaden paquetes de la comunidad en `rules/community/` (revisar la licencia de cada uno; algunos son solo no comercial) y listas de hashes (p. ej. las exportaciones de MalwareBazaar, formato compatible). Bajar archivos requiere el permiso explícito del usuario.
- Fase 4 (hecha): `yara-x` con reglas por archivo en su propio espacio de nombres (un archivo roto se omite y se avisa), metadatos `severity`/`family`/`description`; una regla con `family` genera el hallazgo `yara_familia` y una coincidencia de hash genera `hash_conocido`: ambos son los "conocido peligroso" que usará la fase 5 para cortar en el filtro 1. Las firmas se aplican a cada archivo y a cada miembro de comprimidos. Los patrones de las reglas incluidas van en hexadecimal para que Defender no marque la carpeta `rules/`. El EICAR solo se arma en memoria en las pruebas.
- Fase 3 (hecha): scripts, Office (oletools), PDF, RTF, LNK y comprimidos zip/tar/gz/bz2/xz, todo en memoria con límites en `Config` (profundidad 3, 1000 archivos, 32 MB por archivo, 128 MB en total, razón de compresión 100:1). Cada archivo dentro de un comprimido guarda su SHA-256/SHA-1/MD5 en `archive.members` para cruzarlos con la lista local de hashes en la fase 4. Los archivos con contraseña no se intentan abrir.
- Calibración de la fase 3 (500 scripts, 150 documentos y 80 comprimidos reales de esta PC): 0 altos entre scripts y documentos; 2 medios en scripts (JS minificado de Edge DevTools) y 1 en documentos (un PDF de DaVinci con JavaScript al abrir). El JS minificado legítimo es la principal fuente de ruido: esos casos quedan "indeterminados" y pasan al filtro 2.
- Calibración de la fase 2 (barrido de 604 `.exe` de System32): 510 sin hallazgos, 77 bajos, 17 medios, 0 altos. Los medios son kernel, hipervisor, DRM y herramientas que usan APIs de teclado o descarga. Las APIs importadas son evidencia débil (hasta `kernel32.dll` importa las de inyección): por eso `pe_api_inyeccion` es MEDIO, y el puntaje de la fase 5 debe combinarlas con empaquetado, sin firma, etc.
