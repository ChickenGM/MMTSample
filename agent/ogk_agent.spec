# PyInstaller build specification for OpenGuard Kids Agent (Windows x64)
a = Analysis(
    ['cli.py'],
    pathex=['..'],
    binaries=[],
    datas=[('../common/i18n/strings.vi.json', 'common/i18n'), ('../tests/data/categories_200.json', 'tests/data')],
    hiddenimports=['win32timezone', 'dnslib', 'tldextract', 'pystray._win32'],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='ogk-agent',
    debug=False,
    strip=False,
    upx=True,
    console=True,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=True, name='ogk-agent')
