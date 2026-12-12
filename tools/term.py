#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""term.py -- tiny ANSI colour helper for the Smart Life / flasher CLI output.

Stdlib only. Colour is emitted ONLY when it is safe to:
  * stdout is a real terminal (not a pipe/redirect), and
  * NO_COLOR is unset (https://no-color.org), and
  * on Windows, the console accepts VT sequences (enabled here via the Win32
    API; native on Windows Terminal / modern conhost, Win10 1511+).

So piped output, file redirects, and the tools' --self-test runs (captured by
subprocess, hence not a TTY) all stay plain -- nothing to strip downstream.

Use the semantic helpers (head/good/warn/bad/dim), not raw codes, so the colour
scheme stays in one place. Each returns the text unchanged when colour is off.
"""
import os
import sys

_CODES = {'bold': '1', 'dim': '2', 'red': '31', 'green': '32',
          'yellow': '33', 'cyan': '36'}
_RESET = '\033[0m'


def _enable_windows_vt():
    """Turn on ENABLE_VIRTUAL_TERMINAL_PROCESSING for stdout+stderr. Returns
    True if the console accepts VT sequences afterwards."""
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        ok = True
        for handle_id in (-11, -12):          # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                ok = False
                continue
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return ok
    except Exception:                          # noqa: BLE001 -- any failure = no colour
        return False


def _supported():
    if os.environ.get('NO_COLOR'):
        return False
    if not (hasattr(sys.stdout, 'isatty') and sys.stdout.isatty()):
        return False
    if os.name == 'nt':
        return _enable_windows_vt()
    return True


ENABLED = _supported()


def paint(text, *styles):
    if not ENABLED or not styles:
        return text
    pre = ''.join('\033[%sm' % _CODES[s] for s in styles if s in _CODES)
    return pre + text + _RESET if pre else text


def head(text):
    return paint(text, 'bold', 'cyan')


def good(text):
    return paint(text, 'green')


def warn(text):
    return paint(text, 'yellow')


def bad(text):
    return paint(text, 'red')


def dim(text):
    return paint(text, 'dim')


if __name__ == '__main__':
    print('colour %s (stdout tty=%s, NO_COLOR=%r)'
          % ('ON' if ENABLED else 'OFF',
             hasattr(sys.stdout, 'isatty') and sys.stdout.isatty(),
             os.environ.get('NO_COLOR')))
    print(head('== a section header =='))
    print('  ' + good('[ok]') + ' something worked')
    print('  ' + warn('WARNING: something to watch'))
    print('  ' + bad('FAIL CREDENTIALS: something broke'))
    print('  ' + dim('(a quiet aside)'))
