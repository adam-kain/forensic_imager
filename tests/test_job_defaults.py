from pathlib import Path

html = Path('web/templates/index.html').read_text()
app = Path('web/app.py').read_text()
engine = Path('core/imaging_engine.py').read_text()

assert '<option value="E01" selected>' in html
assert '<option value="best" selected>' in html
assert 'id="split-size" value="8192"' in html
assert "fmt = body.get('format', 'E01')" in app
assert "compression = body.get('compression', 'best')" in app
assert "split_size_mb = int(body.get('split_size_mb', 8192))" in app
assert 'compression: CompressionLevel = CompressionLevel.BEST' in engine
assert 'split_size_mb: int = 8192' in engine
print('job defaults regression test passed')
