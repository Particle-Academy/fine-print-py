from __future__ import annotations

import builtins
import os
from unittest.mock import patch

import pytest

from fine_print import page_count, read, read_unredacted
from fine_print.exceptions import RefusedException


def owned_pdf() -> bytes:
    stream = b'BT /F1 12 Tf 72 720 Td (Synthetic) Tj ET'
    objects = [
        b'<< /Type /Catalog /Pages 2 0 R >>',
        b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
        b'<< /Length ' + str(len(stream)).encode() + b' >>\nstream\n' + stream + b'\nendstream',
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    ]
    pdf = b'%PDF-1.4\n'
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf += str(number).encode() + b' 0 obj\n' + body + b'\nendobj\n'
    xref = len(pdf)
    pdf += b'xref\n0 6\n0000000000 65535 f \n'
    pdf += b''.join(f'{offset:010d} 00000 n \n'.encode() for offset in offsets[1:])
    return pdf + b'trailer\n<< /Root 1 0 R /Size 6 >>\nstartxref\n' + str(xref).encode() + b'\n%%EOF\n'


APIS = [read, read_unredacted, page_count]


def accepted(api, result):
    if api is page_count:
        assert result == 1
    else:
        assert result.get('ok', True)
        assert result['pages']
        assert 'Synthetic' in result['pages'][0]['text']


@pytest.mark.parametrize('api', APIS, ids=lambda api: api.__name__)
@pytest.mark.parametrize('kind', ['absolute', 'relative', 'parent relative'])
def test_source_contents_never_open_a_local_file(api, kind, tmp_path, monkeypatch):
    nested = tmp_path / 'nested'
    nested.mkdir()
    data = owned_pdf()
    (tmp_path / 'owned.pdf').write_bytes(data)
    (nested / 'owned.pdf').write_bytes(data)
    monkeypatch.chdir(nested)
    name = {'absolute': str(tmp_path / 'owned.pdf'), 'relative': 'owned.pdf', 'parent relative': '../owned.pdf'}[kind]
    accepted(api, api(name))  # the released reader does open this owned fixture
    with patch('os.path.isfile', wraps=os.path.isfile) as stat, patch('builtins.open', wraps=builtins.open) as opened:
        if api is page_count:
            with pytest.raises(RefusedException) as caught:
                api(name, source='bytes')
            assert not isinstance(caught.value, TypeError)
        else:
            assert api(name, source='bytes')['ok'] is False
        assert not stat.called
        assert not opened.called
    accepted(api, api(data, source='bytes'))
    accepted(api, api(data.decode('ascii'), source='bytes'))
    accepted(api, api(name, source='path'))


@pytest.mark.parametrize('api', APIS, ids=lambda api: api.__name__)
def test_explicit_missing_path_does_not_fall_back_to_contents(api, tmp_path):
    with pytest.raises(RuntimeError):
        api(str(tmp_path / 'absent.pdf'), source='path')
    with pytest.raises((RuntimeError, TypeError)):
        api(owned_pdf(), source='path')


@pytest.mark.parametrize('api', APIS, ids=lambda api: api.__name__)
@pytest.mark.parametrize('mode', [None, 'bytes', 'path'])
def test_scheme_sources_are_not_probed(api, mode):
    address = 'ftp://example.com/owned.pdf'
    options = {} if mode is None else {'source': mode}
    with patch('os.path.isfile', wraps=os.path.isfile) as stat, patch('builtins.open', wraps=builtins.open) as opened:
        if mode == 'path':
            with pytest.raises(RuntimeError):
                api(address, **options)
        elif api is page_count:
            with pytest.raises(RefusedException) as caught:
                api(address, **options)
            assert not isinstance(caught.value, TypeError)
        else:
            assert api(address, **options)['ok'] is False
        assert not stat.called
        assert not opened.called


@pytest.mark.parametrize('api', APIS, ids=lambda api: api.__name__)
@pytest.mark.parametrize('mode', ['auto', False, 7])
def test_invalid_source_is_a_caller_error(api, mode):
    with pytest.raises(ValueError):
        api(owned_pdf(), source=mode)
