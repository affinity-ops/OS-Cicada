# © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
# SPDX-License-Identifier: Apache-2.0

"""
Tests for archival_worker — audit-ledger partitions must NEVER be dropped
without a confirmed durable archive (H-15).

Heavy optional deps (pandas, pyarrow, boto3, psycopg2, dateutil) are stubbed
when not installed so these tests run with only pytest.
"""
import importlib
import sys
import types
from unittest.mock import MagicMock, patch

import pytest


def _stub_missing(name, **attrs):
    try:
        importlib.import_module(name)
    except Exception:
        mod = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        sys.modules[name] = mod


_stub_missing("psycopg2", connect=MagicMock(), sql=MagicMock())
_stub_missing("pandas", read_sql_query=MagicMock())
_stub_missing("pyarrow")
_stub_missing("pyarrow.parquet")
_stub_missing("boto3", client=MagicMock())
_stub_missing("dateutil")
_stub_missing("dateutil.relativedelta")
if not hasattr(sys.modules["dateutil.relativedelta"], "relativedelta"):
    from datetime import timedelta

    def _relativedelta(days=0, months=0):
        return timedelta(days=days + 30 * months)

    sys.modules["dateutil.relativedelta"].relativedelta = _relativedelta

import archival_worker  # noqa: E402


@pytest.fixture
def parquet_file(tmp_path):
    f = tmp_path / "action_ledger_y2020m01.parquet"
    f.write_bytes(b"x" * 128)
    return str(f)


class TestUploadToS3FailsClosed:
    def test_returns_false_when_bucket_unset(self, parquet_file):
        with patch.object(archival_worker, "S3_BUCKET", ""):
            assert archival_worker.upload_to_s3(parquet_file, "k") is False

    def test_returns_false_when_upload_raises(self, parquet_file):
        client = MagicMock()
        client.upload_file.side_effect = RuntimeError("AccessDenied")
        with patch.object(archival_worker, "S3_BUCKET", "bucket"), \
                patch.object(archival_worker.boto3, "client", return_value=client):
            assert archival_worker.upload_to_s3(parquet_file, "k") is False

    def test_returns_false_when_remote_size_mismatches(self, parquet_file):
        client = MagicMock()
        client.head_object.return_value = {"ContentLength": 1}
        with patch.object(archival_worker, "S3_BUCKET", "bucket"), \
                patch.object(archival_worker.boto3, "client", return_value=client):
            assert archival_worker.upload_to_s3(parquet_file, "k") is False

    def test_returns_true_only_when_durable_and_verified(self, parquet_file):
        client = MagicMock()
        client.head_object.return_value = {"ContentLength": 128}
        with patch.object(archival_worker, "S3_BUCKET", "bucket"), \
                patch.object(archival_worker.boto3, "client", return_value=client):
            assert archival_worker.upload_to_s3(parquet_file, "k") is True
        client.upload_file.assert_called_once()
        client.head_object.assert_called_once()


class _FakeQuery(str):
    def as_string(self, _conn):
        return str(self)


class _FakeSQL:
    """Minimal psycopg2.sql stand-in so no real connection is needed."""

    @staticmethod
    def SQL(text):
        class _T:
            def format(self, ident):
                return _FakeQuery(text.replace("{}", str(ident)))
        return _T()

    @staticmethod
    def Identifier(name):
        return name


class TestPartitionNeverDroppedWithoutArchive:
    def _run(self, upload_result):
        conn = MagicMock()
        cur = conn.cursor.return_value
        cur.fetchall.return_value = [("action_ledger_y2020m01",)]
        df = MagicMock()
        df.__len__ = lambda self: 3

        with patch.object(archival_worker, "get_db_connection", return_value=conn), \
                patch.object(archival_worker.pd, "read_sql_query", return_value=df), \
                patch.object(archival_worker, "upload_to_s3", return_value=upload_result), \
                patch.object(archival_worker, "LOCAL_ARCHIVE_DIR", "/tmp/cicada_test_archives"), \
                patch.object(archival_worker, "sql", _FakeSQL):
            archival_worker.check_and_archive_partitions()
        return cur

    @staticmethod
    def _dropped(cur):
        return any("DROP TABLE" in str(c.args[0]) for c in cur.execute.call_args_list)

    def test_no_drop_when_upload_false(self):
        assert not self._dropped(self._run(False))

    def test_no_drop_when_upload_truthy_but_not_true(self):
        # Defence in depth: only the literal True from upload_to_s3 may authorise a DROP.
        assert not self._dropped(self._run("yes"))

    def test_drop_only_when_upload_confirmed(self):
        assert self._dropped(self._run(True))
