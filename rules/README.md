# Reglas YARA

Pepe AV carga todo lo que termine en `.yar` o `.yara` de esta carpeta y de sus subcarpetas
(`rules/community/` es un buen lugar para reglas de terceros).

- `pepe_basicas.yar`: reglas propias iniciales (EICAR, Mimikatz, webshell PHP, nota de ransomware).
- Un archivo con errores de sintaxis se omite y se avisa en el reporte; no detiene el análisis.
- Metadatos que entiende el programa: `severity` (`bajo`/`medio`/`alto`), `family` (marca la regla como
  malware **conocido**) y `description`.

## Reglas de la comunidad

No se descargan solas. Si quieres añadirlas, baja los repositorios que prefieras y copia los `.yar`
en `rules/community/`. **Revisa la licencia de cada repositorio antes de usarlo** (algunos son solo para
uso no comercial) y prueba que no den falsos positivos con tus archivos legítimos.
