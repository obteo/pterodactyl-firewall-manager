from pathlib import Path
import json, zipfile, subprocess
root = Path(__file__).resolve().parent
source = root / 'extension'
subprocess.run(['node', '--input-type=module', '--check'], input=(source / 'dist/client.js').read_bytes(), check=True)
version = json.loads((source / 'extension.json').read_text())['version']
output = root / f'pterodactyl-firewall-{version}.pteroext'
with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as z:
    for path in sorted(source.rglob('*')):
        if path.is_file():
            z.write(path, path.relative_to(source))
print(output)
