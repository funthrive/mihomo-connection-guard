"""Build the native blocker without starting a GUI or accessing live providers."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path)
    parser.add_argument('--objects', action='store_true')
    parser.add_argument('--test', action='store_true')
    args = parser.parse_args()
    out = args.out or ROOT / 'build'
    out.mkdir(parents=True, exist_ok=True)
    gcc = Path('C:/msys64/ucrt64/bin/gcc.exe')
    flags = ['-std=c11', '-ffile-prefix-map='+str(ROOT)+'=.', '-O2', '-s', '-Wall', '-Wextra', '-Wformat=2',
             '-Werror=implicit-function-declaration', '-Werror=incompatible-pointer-types',
             '-Wno-misleading-indentation', '-fstack-protector-strong']
    sources = ['util', 'identity', 'recognition', 'monitor', 'policy', 'network', 'publication', 'backend', 'ui_metrics']
    if args.test:
        flags.append('-DCG_TESTING')
        sources += ['test_native']
    elif not args.objects:
        sources += ['main', 'ui']
    objects = []
    commands = []
    for name in sources + ['cJSON']:
        src = ROOT / ('vendor' if name == 'cJSON' else 'tests' if name == 'test_native' else 'src') / (name + '.c')
        obj = out / (name + '.o')
        command = [str(gcc), *flags, '-c', str(src), '-o', str(obj)]
        commands.append(command)
        subprocess.run(command, check=True)
        objects.append(str(obj))
    if not args.objects:
        if not args.test:
            resource = out / 'resources.o'
            command = [str(gcc.with_name('windres.exe')), '-i', str(ROOT / 'src/resources.rc'),
                       '-I', str(ROOT / 'src'), '-o', str(resource)]
            commands.append(command)
            subprocess.run(command, check=True)
            objects.append(str(resource))
        exe = out / ('guard-tests.exe' if args.test else 'connection_prompt.exe')
        command = [str(gcc), *objects, '-o', str(exe), '-static', '-static-libgcc',
                   '-Wl,--nxcompat,--dynamicbase,--high-entropy-va', '-Wl,--stack,4194304',
                   *([] if args.test else ['-municode', '-mwindows']),
                   '-lwinhttp', '-lwintrust', '-lcrypt32', '-lversion', '-lbcrypt',
                   '-liphlpapi', '-lws2_32', '-lshell32', '-lcomctl32', '-luxtheme',
                   '-lgdi32', '-luser32', '-ladvapi32', '-lpsapi', '-lnormaliz', '-lshcore', '-lssp']
        commands.append(command)
        subprocess.run(command, check=True)
        print(json.dumps({'binary': str(exe), 'bytes': exe.stat().st_size,
                          'sha256': hashlib.sha256(exe.read_bytes()).hexdigest()}))
    (out / 'build-commands.json').write_text(json.dumps(commands, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
