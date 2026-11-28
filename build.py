from pathlib import Path
import json, zipfile
root = Path(__file__).resolve().parent
source = root / 'extension'
version = json.loads((source / 'extension.json').read_text())['version']
output = root / f'firewall-manager-{version}.pteroext'
with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as z:
    for path in sorted(source.rglob('*')):
        if path.is_file():
            z.write(path, path.relative_to(source))
print(output)
