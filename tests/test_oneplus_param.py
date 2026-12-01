import tempfile
import unittest
import hashlib
import json
from pathlib import Path
from struct import pack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from edlclient.Library.Modules import oneplus_param as op
from edlclient.Library.Modules.init import (
    _build_param_result,
    _ensure_param_result_paths_available,
    _persist_param_transaction,
    _persist_param_result,
    _result_paths,
    _validate_param_transaction,
    _write_exclusive_verified,
    modules,
)
from edlclient.Library.Modules.oneplus import oneplus as OnePlusModule


class ParamWriteTests(unittest.TestCase):
    def test_failed_decryption_does_not_mutate_input(self):
        tool = op.paramtools(0, 0)
        data = bytearray(0x50000)
        before = bytes(data)
        with patch.object(tool, "decryptsid_metadata", return_value=(None,) * 5):
            with patch.object(tool, "encryptsid") as encrypt:
                with self.assertRaisesRegex(ValueError, "SID 0x13c"):
                    tool.setparamvalue(data, 0x13C, 0x80, 1)
                encrypt.assert_not_called()
        self.assertEqual(bytes(data), before)

    def test_valid_encrypted_record_still_updates(self):
        tool = op.paramtools(0, 0)
        base = 0x12C * 0x400
        data = bytearray(base + 0x1000)
        data[base:] = tool.encryptsid(bytes(0xB80), 1, 1, 0)
        before = bytes(data)
        result = tool.setparamvalue(data, 0x12C, 0x80, 7)
        item, hv, cv, counter = tool.decryptsid(result[base:])
        self.assertIsNotNone(item)
        self.assertEqual(item[:4], b"\x07\x00\x00\x00")
        self.assertEqual(item[4:], bytes(0xB80 - 4))
        self.assertEqual((hv, cv, counter), (1, 1, 2))
        self.assertEqual(result[:base], before[:base])
        self.assertEqual(len(result), len(before))
        self.assertEqual(bytes(data), before)

    def test_cli_failure_preserves_output_state(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                with tempfile.TemporaryDirectory() as folder:
                    source = Path(folder) / "param.bin"
                    source.write_bytes(bytes(0x50000))
                    output = Path(str(source) + ".patched")
                    if existing:
                        output.write_bytes(b"keep this file")
                    args = [
                        "oneplus_param.py",
                        "setparam",
                        str(source),
                        "0x13C",
                        "0x80",
                        "1",
                    ]
                    with patch("sys.argv", args):
                        with patch.object(op.paramtools, "decryptsid_metadata", return_value=(None,) * 5):
                            with self.assertRaises(ValueError):
                                op.main()
                    self.assertEqual(source.read_bytes(), bytes(0x50000))
                    if existing:
                        self.assertEqual(output.read_bytes(), b"keep this file")
                    else:
                        self.assertFalse(output.exists())

    def test_string_options_are_normalized(self):
        tool = op.paramtools("1", "0x0489991e")
        self.assertEqual(tool.mode, 1)
        self.assertEqual(tool.serial, 0x0489991E)
        self.assertNotEqual(tool.aes_key, unhex_static_key())

    def test_mode_one_requires_serial(self):
        with self.assertRaisesRegex(ValueError, "requires a serial number"):
            op.paramtools("1", None)

    def test_serial_is_limited_to_unsigned_32_bit_range(self):
        for serial in (-1, 0x100000000):
            with self.subTest(serial=serial):
                with self.assertRaisesRegex(ValueError, "unsigned 32-bit range"):
                    op.paramtools(0, serial, project="20854")

    def test_project_20854_selects_keys_by_record_version(self):
        serial = 0x0489991E
        tool = op.paramtools(0, serial, project="20854")
        expected_cv2 = hashlib.sha256(
            f"a9264fbf8a{serial:08x}6b4487ea".encode("ascii")
        ).digest()[:16]

        self.assertEqual(tool.key_for_record(1), unhex_static_key())
        self.assertEqual(tool.key_for_record(2), expected_cv2)

    def test_project_20854_cv2_round_trip_uses_the_record_key(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        item = bytearray(0xB80)
        item[:12] = b"cv2 fixture\x00"
        record = tool.encryptsid(item, 1, 2, 3)

        decoded, hv, cv, counter = tool.decryptsid(record)

        self.assertEqual(decoded, item)
        self.assertEqual((hv, cv, counter), (1, 2, 4))

    def test_project_20854_rejects_unknown_record_version(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        with self.assertRaisesRegex(ValueError, "unsupported PARAM crypto version"):
            tool.key_for_record(3)

    def test_project_20854_rejects_unsupported_header_version(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        record = tool.encryptsid(bytes(0xB80), 2, 1, 1)

        with self.assertRaisesRegex(ValueError, "unsupported PARAM header version"):
            tool.decryptsid_metadata(record)

    def test_project_20854_rejects_unsupported_record_crypto_version(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        record = bytearray(tool.encryptsid(bytes(0xB80), 1, 1, 1))
        record[5] = 3

        with self.assertRaisesRegex(ValueError, "unsupported PARAM crypto version"):
            tool.decryptsid_metadata(record)

    def test_project_20854_rejects_nonzero_decrypted_marker(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        record = bytearray(tool.encryptsid(bytes(0xB80), 1, 1, 1))
        aes = op.cryptutils().aes()
        hashes = op.cryptutils().hash()
        ciphertext = record[0x400:0x1000]
        plaintext = bytearray(aes.aes_cbc(tool.key_for_record(1), tool.aes_iv, ciphertext))
        plaintext[0x10] = 1
        ciphertext = aes.aes_cbc(tool.key_for_record(1), tool.aes_iv, plaintext, False)
        record[0x80:0x90] = hashes.md5(ciphertext)
        record[0x400:0x1000] = ciphertext

        with self.assertRaisesRegex(ValueError, "decrypted marker is not zero"):
            tool.decryptsid_metadata(record)

    def test_project_20854_requires_exact_param_image_size(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        for size in (op.PROJECT_20854_PARAM_SIZE - 1, op.PROJECT_20854_PARAM_SIZE + 1):
            with self.subTest(size=size):
                with self.assertRaisesRegex(ValueError, "must be 0x800000 bytes"):
                    tool.verify_encrypted_pair(bytes(size), 0x12C)

    def test_encrypted_parser_visits_primary_and_backup_records(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        with patch.object(tool, "parse_encrypted") as parse:
            tool.parse_encrypted_fields(bytes(op.PROJECT_20854_PARAM_SIZE))

        self.assertEqual(
            [call.args[1] for call in parse.call_args_list],
            [
                0x12C,
                0x130,
                0x134,
                0x138,
                0x13C,
                0x32C,
                0x330,
                0x334,
                0x338,
                0x33C,
            ],
        )

    def test_full_width_counters_and_reserved_header_are_preserved(self):
        tool = op.paramtools(0, 0)
        base = 0x12C * 0x400
        data = bytearray(base + 0x1000)
        template = bytearray(0x1000)
        template[0x20:0x30] = bytes(range(0x10))
        record = tool.encryptsid(
            bytes(0xB80), 1, 1, 0x12345678, 0x89ABCDEF, template=template)
        data[base:] = record

        result = tool.setparamvalue(data, 0x12C, 0x80, 7)
        item, hv, cv, update, recovery = tool.decryptsid_metadata(result[base:])

        self.assertEqual(item[:4], pack("<I", 7))
        self.assertEqual((hv, cv), (1, 1))
        self.assertEqual(update, 0x1234567A)
        self.assertEqual(recovery, 0x89ABCDEF)
        self.assertEqual(result[base + 0x20:base + 0x30], bytes(range(0x10)))

    def test_update_counter_overflow_is_rejected_without_mutation(self):
        tool = op.paramtools(0, 0)
        base = 0x12C * 0x400
        data = bytearray(base + 0x1000)
        record = bytearray(tool.encryptsid(bytes(0xB80), 1, 1, 0))
        record[0x10:0x14] = pack("<I", 0xFFFFFFFF)
        data[base:] = record
        before = bytes(data)

        with self.assertRaisesRegex(ValueError, "cannot be advanced"):
            tool.setparamvalue(data, 0x12C, 0x80, 7)

        self.assertEqual(bytes(data), before)

    def test_pair_edit_updates_identical_primary_and_backup_records(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        data = bytearray(op.PROJECT_20854_PARAM_SIZE)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        data[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        data[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record
        before = bytes(data)

        result = tool.setparamvalue_pair(data, primary_sid, 0x80, 3)
        info = tool.verify_encrypted_pair(result, primary_sid)
        primary = result[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000]
        item, _, _, update, recovery = tool.decryptsid_metadata(primary)

        self.assertEqual(item[:4], pack("<I", 3))
        self.assertEqual((update, recovery), (3, 15))
        self.assertEqual(info["backup_sid"], backup_sid)
        self.assertEqual(bytes(data), before)
        self.assertEqual(result[:primary_sid * 0x400], before[:primary_sid * 0x400])

    def test_pair_edit_refuses_divergent_records(self):
        tool = op.paramtools(0, 0)
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        data = bytearray((backup_sid * 0x400) + 0x1000)
        primary = tool.encryptsid(bytes(0xB80), 1, 1, 2, 15)
        backup = tool.encryptsid(bytes(0xB80), 1, 1, 3, 15)
        data[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = primary
        data[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = backup
        before = bytes(data)

        with self.assertRaisesRegex(ValueError, "not byte-identical"):
            tool.setparamvalue_pair(data, primary_sid, 0x80, 3)

        self.assertEqual(bytes(data), before)

    def test_project_20854_enable_ops_updates_the_pair_only(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        data = bytearray(op.PROJECT_20854_PARAM_SIZE)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        primary_start = primary_sid * 0x400
        backup_start = backup_sid * 0x400
        data[primary_start:primary_start + 0x1000] = record
        data[backup_start:backup_start + 0x1000] = record
        before = bytes(data)

        result = tool.enable_ops(data, True)

        self.assertEqual(result[:primary_start], before[:primary_start])
        self.assertEqual(
            result[primary_start + 0x1000:backup_start],
            before[primary_start + 0x1000:backup_start],
        )
        self.assertEqual(result[backup_start + 0x1000:], before[backup_start + 0x1000:])
        self.assertEqual(
            result[primary_start:primary_start + 0x1000],
            result[backup_start:backup_start + 0x1000],
        )

    def test_setparampair_cli_writes_a_verified_pair(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        data = bytearray(op.PROJECT_20854_PARAM_SIZE)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        data[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        data[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record

        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "param.bin"
            source.write_bytes(data)
            args = [
                "oneplus_param.py",
                "setparampair",
                str(source),
                "0x12C",
                "0x80",
                "3",
                "--serial=0x0489991E",
                "--project=20854",
            ]
            with patch("sys.argv", args):
                op.main()

            patched = Path(str(source) + ".patched").read_bytes()
            info = tool.verify_encrypted_pair(patched, primary_sid)

            self.assertEqual(source.read_bytes(), data)
            self.assertEqual(info["update_counter"], 3)
            self.assertEqual(info["recovery_counter"], 15)

    def test_pair_edit_rejects_a_semantic_noop(self):
        tool = op.paramtools(0, 0)
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        data = bytearray((backup_sid * 0x400) + 0x1000)
        item = bytearray(0xB80)
        item[:4] = pack("<I", 3)
        record = tool.encryptsid(item, 1, 1, 1, 15)
        data[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        data[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record

        with self.assertRaisesRegex(ValueError, "already contains"):
            tool.setparamvalue_pair(data, primary_sid, 0x80, 3)

    def test_encrypted_field_bounds_are_enforced(self):
        tool = op.paramtools(0, 0)
        base = 0x12C * 0x400
        data = bytearray(base + 0x1000)
        data[base:] = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        before = bytes(data)

        for offset in (0x7F, 0xBFE):
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "out of range"):
                    tool.setparamvalue(data, 0x12C, offset, 3)
                self.assertEqual(bytes(data), before)

    def test_paired_edit_manifest_verifies_exact_scope_and_metadata(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        original = bytearray(op.PROJECT_20854_PARAM_SIZE)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        original[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        original[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record
        original = bytes(original)
        patched = tool.setparamvalue_pair(original, primary_sid, 0x80, 3)

        manifest = tool.verify_paired_edit(original, patched, primary_sid, 0x80, 3)

        self.assertEqual(manifest["format"], "oneplus-param-paired-edit-v1")
        self.assertEqual(manifest["original"]["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(manifest["patched"]["sha256"], hashlib.sha256(patched).hexdigest())
        self.assertEqual(manifest["source_record"]["update_counter"], 2)
        self.assertEqual(manifest["patched_record"]["update_counter"], 3)
        self.assertEqual(manifest["patched_record"]["recovery_counter"], 15)
        self.assertTrue(all(manifest["checks"].values()))
        self.assertGreater(manifest["changed_byte_count"], 0)
        self.assertGreater(len(manifest["changed_ranges"]), 0)

    def test_paired_edit_verifier_rejects_out_of_scope_change(self):
        tool = op.paramtools(0, 0)
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        original = bytearray((backup_sid * 0x400) + 0x1000)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        original[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        original[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record
        original = bytes(original)
        patched = tool.setparamvalue_pair(original, primary_sid, 0x80, 3)
        tampered = bytearray(patched)
        tampered[0] ^= 1

        with self.assertRaisesRegex(ValueError, "outside the selected record pair"):
            tool.verify_paired_edit(original, tampered, primary_sid, 0x80, 3)

    def test_paired_edit_verifier_rejects_reserved_header_change(self):
        tool = op.paramtools(0, 0)
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        original = bytearray((backup_sid * 0x400) + 0x1000)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        original[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        original[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record
        original = bytes(original)
        tampered = bytearray(tool.setparamvalue_pair(original, primary_sid, 0x80, 3))
        tampered[primary_sid * 0x400 + 0x20] = 1
        tampered[backup_sid * 0x400 + 0x20] = 1

        with self.assertRaisesRegex(ValueError, "reserved header metadata"):
            tool.verify_paired_edit(original, tampered, primary_sid, 0x80, 3)

    def test_verifyparampair_cli_writes_manifest(self):
        tool = op.paramtools(0, 0x0489991E, project="20854")
        primary_sid = 0x12C
        backup_sid = primary_sid + 0x200
        original = bytearray(op.PROJECT_20854_PARAM_SIZE)
        record = tool.encryptsid(bytes(0xB80), 1, 1, 1, 15)
        original[primary_sid * 0x400:(primary_sid * 0x400) + 0x1000] = record
        original[backup_sid * 0x400:(backup_sid * 0x400) + 0x1000] = record
        original = bytes(original)
        patched = tool.setparamvalue_pair(original, primary_sid, 0x80, 3)

        with tempfile.TemporaryDirectory() as folder:
            original_path = Path(folder) / "original.bin"
            patched_path = Path(folder) / "patched.bin"
            original_path.write_bytes(original)
            patched_path.write_bytes(patched)
            args = [
                "oneplus_param.py",
                "verifyparampair",
                str(original_path),
                str(patched_path),
                "0x12C",
                "0x80",
                "3",
                "--serial=0x0489991E",
                "--project=20854",
            ]
            with patch("sys.argv", args):
                op.main()

            manifest_path = Path(str(patched_path) + ".manifest.json")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

            self.assertEqual(manifest["format"], "oneplus-param-paired-edit-v1")
            self.assertTrue(all(manifest["checks"].values()))

    def test_atomic_output_failure_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "param.bin.patched"
            output.write_bytes(b"existing output")

            with patch.object(op.os, "replace", side_effect=OSError("replace failed")):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    op._write_atomic(output, b"replacement")

            self.assertEqual(output.read_bytes(), b"existing output")
            self.assertEqual(list(Path(folder).glob("*.tmp")), [])


class IntegratedOpsTests(unittest.TestCase):
    def make_module(self, param_data):
        firehose = Mock()
        firehose.detect_partition.return_value = (
            True,
            0,
            SimpleNamespace(sector=20, sectors=32),
        )
        firehose.cmd_read_buffer.return_value = SimpleNamespace(data=param_data)
        instance = modules(
            fh=firehose,
            serial=0x0489991E,
            supported_functions=[],
            loglevel=20,
            devicemodel="20854",
            args=None,
        )
        return instance, firehose

    def run_ops(self, instance, backup_path=None, prepare_only=False):
        if backup_path is None:
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            backup_path = Path(folder.name) / "param-before.bin"
        options = f"enable,backup={backup_path}"
        if prepare_only:
            return instance.run("ops", options)
        options += f",confirm={'0' * 64}"
        transaction = {
            "format": "oneplus-param-transaction-v2",
            "operation": "enable",
            "project": "20854",
            "sahara_serial_hex": "0x0489991e",
        }
        with patch(
                "edlclient.Library.Modules.init._validate_param_transaction",
                return_value=transaction), patch(
                "edlclient.Library.Modules.init._persist_param_result"):
            return instance.run("ops", options)

    def test_project_20854_requires_an_explicit_backup_path(self):
        original = bytes(0x100000)
        instance, firehose = self.make_module(original)
        instance.__dict__["ops"] = Mock()

        self.assertFalse(instance.run("ops", "enable"))
        firehose.detect_partition.assert_not_called()

    def test_relative_backup_path_stops_before_write_preparation(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertFalse(
            self.run_ops(instance, Path("relative-param.bin"), prepare_only=True)
        )
        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()

    def test_validation_failure_stops_before_programming(self):
        original = bytes(0x100000)
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.side_effect = ValueError("record failed validation")
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        firehose.cmd_program_buffer.assert_not_called()
        oneplus.run.assert_not_called()

    def test_unchanged_data_is_not_written(self):
        original = bytes(0x100000)
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = original
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        firehose.cmd_program_buffer.assert_not_called()
        oneplus.run.assert_not_called()

    def make_candidate(self):
        original = bytes(0x100000)
        patched = bytearray(original)
        patched[0x4B000] = 1
        return original, bytes(patched)

    def test_candidate_verification_failure_stops_before_write_preparation(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.side_effect = ValueError("unexpected PARAM change")
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()

    def test_artifact_failure_stops_before_write_preparation(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        with patch(
                "edlclient.Library.Modules.init._persist_param_transaction",
                side_effect=OSError("backup write failed")):
            self.assertFalse(self.run_ops(instance, prepare_only=True))

        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()

    def test_first_invocation_prepares_transaction_without_programming(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"

            self.assertTrue(self.run_ops(instance, backup, prepare_only=True))

            self.assertEqual(backup.read_bytes(), original)
            self.assertEqual(
                (Path(folder) / "param-before.candidate.bin").read_bytes(),
                patched,
            )
            self.assertTrue((Path(folder) / "param-before.transaction.json").is_file())

        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()

    def test_failed_program_does_not_claim_success_or_attempt_readback(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = False
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        self.assertEqual(firehose.cmd_read_buffer.call_count, 1)

    def test_empty_readback_fails_after_reported_write_success(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=b""),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        self.assertEqual(firehose.cmd_read_buffer.call_count, 2)

    def test_malformed_readback_fails_without_an_attribute_error(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        self.assertEqual(firehose.cmd_read_buffer.call_count, 2)

    def test_mismatched_readback_fails_after_reported_write_success(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        mismatch = bytearray(patched)
        mismatch[-1] = 1
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=bytes(mismatch)),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        self.assertEqual(oneplus.verify_ops_edit.call_count, 1)

    def test_semantically_invalid_readback_fails_after_exact_match(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=patched),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.side_effect = [
            {},
            ValueError("readback metadata failed validation"),
        ]
        instance.__dict__["ops"] = oneplus

        self.assertFalse(self.run_ops(instance))
        self.assertEqual(oneplus.verify_ops_edit.call_count, 2)

    def test_success_requires_exact_and_semantically_valid_readback(self):
        original, patched = self.make_candidate()
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=patched),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = {"checks": {"verified": True}}
        instance.__dict__["ops"] = oneplus

        self.assertTrue(self.run_ops(instance))
        self.assertEqual(oneplus.verify_ops_edit.call_count, 2)
        firehose.cmd_program_buffer.assert_called_once_with(0, 20, patched, False)
        self.assertEqual(firehose.cmd_read_buffer.call_count, 2)

    def test_exact_prepared_transaction_allows_confirmed_programming(self):
        original, patched = self.make_candidate()
        verification = {"checks": {"verified": True}}
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=patched),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = verification
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["candidate"]["sha256"]

            self.assertTrue(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )
            readback_path, result_path = _result_paths(backup)
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(readback_path.read_bytes(), patched)
            self.assertEqual(result["outcome"], "verified")
            self.assertTrue(result["checks"]["readback_matches_candidate"])
            self.assertTrue(result["checks"]["semantic_verification_passed"])

        oneplus.run.assert_called_once_with()
        firehose.cmd_program_buffer.assert_called_once_with(0, 20, patched, False)

    def test_existing_result_artifact_stops_before_write_preparation(self):
        original, patched = self.make_candidate()
        verification = {"checks": {"verified": True}}
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.return_value = verification
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["candidate"]["sha256"]
            _, result_path = _result_paths(backup)
            result_path.write_bytes(b"preserve existing result")

            self.assertFalse(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )
            self.assertEqual(result_path.read_bytes(), b"preserve existing result")

        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()

    def test_mismatched_readback_is_saved_with_failure_receipt(self):
        original, patched = self.make_candidate()
        mismatch = bytearray(patched)
        mismatch[-1] = 1
        mismatch = bytes(mismatch)
        verification = {"checks": {"verified": True}}
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=mismatch),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = verification
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["candidate"]["sha256"]

            self.assertFalse(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )
            readback_path, result_path = _result_paths(backup)
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(readback_path.read_bytes(), mismatch)
            self.assertEqual(result["outcome"], "readback-mismatch")
            self.assertFalse(result["checks"]["readback_matches_candidate"])

        oneplus.run.assert_called_once_with()
        firehose.cmd_program_buffer.assert_called_once_with(0, 20, patched, False)

    def test_program_failure_saves_receipt_without_readback(self):
        original, patched = self.make_candidate()
        verification = {"checks": {"verified": True}}
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = False
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.return_value = verification
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["candidate"]["sha256"]

            self.assertFalse(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )
            readback_path, result_path = _result_paths(backup)
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertFalse(readback_path.exists())
            self.assertEqual(result["outcome"], "program-reported-failure")
            self.assertFalse(result["checks"]["program_reported_success"])

        oneplus.run.assert_called_once_with()
        firehose.cmd_program_buffer.assert_called_once_with(0, 20, patched, False)

    def test_changed_semantic_verification_is_saved_as_failure(self):
        original, patched = self.make_candidate()
        verification = {"checks": {"verified": True}}
        changed_verification = {"checks": {"verified": "changed"}}
        instance, firehose = self.make_module(original)
        firehose.cmd_program_buffer.return_value = True
        firehose.cmd_read_buffer.side_effect = [
            SimpleNamespace(data=original),
            SimpleNamespace(data=patched),
        ]
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.run.return_value = True
        oneplus.verify_ops_edit.side_effect = [verification, changed_verification]
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["candidate"]["sha256"]

            self.assertFalse(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )
            readback_path, result_path = _result_paths(backup)
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertEqual(readback_path.read_bytes(), patched)
            self.assertEqual(result["outcome"], "semantic-verification-mismatch")
            self.assertFalse(result["checks"]["semantic_verification_passed"])
            self.assertEqual(result["semantic_verification"], changed_verification)

        oneplus.run.assert_called_once_with()
        firehose.cmd_program_buffer.assert_called_once_with(0, 20, patched, False)

    def test_wrong_confirmation_stops_before_write_preparation(self):
        original, patched = self.make_candidate()
        verification = {"checks": {"verified": True}}
        instance, firehose = self.make_module(original)
        oneplus = Mock()
        oneplus.enable_ops.return_value = patched
        oneplus.verify_ops_edit.return_value = verification
        instance.__dict__["ops"] = oneplus

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup,
                original,
                patched,
                verification,
                "20854",
                0x0489991E,
                True,
            )
            confirmation = transaction["files"]["baseline"]["sha256"]

            self.assertFalse(
                instance.run(
                    "ops",
                    f"enable,backup={backup},confirm={confirmation}",
                )
            )

        oneplus.run.assert_not_called()
        firehose.cmd_program_buffer.assert_not_called()


class ParamTransactionArtifactTests(unittest.TestCase):
    def make_validation_bundle(self, folder):
        backup = Path(folder) / "param-before.bin"
        original = b"baseline PARAM bytes"
        candidate = b"candidate PARAM bytes"
        verification = {"checks": {"verified": True}}
        transaction = _persist_param_transaction(
            backup,
            original,
            candidate,
            verification,
            "20854",
            0x0489991E,
            True,
        )
        return backup, original, candidate, verification, transaction

    def test_failed_byte_verification_removes_the_new_artifact(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "param-before.bin"

            with patch.object(Path, "read_bytes", return_value=b"corrupt reread"):
                with self.assertRaisesRegex(OSError, "Verification failed"):
                    _write_exclusive_verified(target, b"baseline PARAM bytes")

            self.assertFalse(target.exists())

    def test_transaction_bundle_is_exclusive_and_byte_verified(self):
        original = b"baseline PARAM bytes"
        candidate = b"candidate PARAM bytes"
        verification = {"format": "test-verification", "checks": {"verified": True}}

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            transaction = _persist_param_transaction(
                backup, original, candidate, verification, "20854", 0x0489991E, True)
            candidate_path = Path(folder) / "param-before.candidate.bin"
            manifest_path = Path(folder) / "param-before.transaction.json"
            saved_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

            self.assertEqual(backup.read_bytes(), original)
            self.assertEqual(candidate_path.read_bytes(), candidate)
            self.assertEqual(saved_manifest, transaction)
            self.assertEqual(transaction["format"], "oneplus-param-transaction-v2")
            self.assertEqual(transaction["operation"], "enable")
            self.assertEqual(transaction["stage"], "pre-write")
            self.assertEqual(transaction["project"], "20854")
            self.assertEqual(transaction["sahara_serial_hex"], "0x0489991e")
            self.assertEqual(
                transaction["files"]["baseline"]["sha256"],
                hashlib.sha256(original).hexdigest(),
            )
            self.assertEqual(
                transaction["files"]["candidate"]["sha256"],
                hashlib.sha256(candidate).hexdigest(),
            )

    def test_transaction_manifest_is_deterministic(self):
        manifests = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as folder:
                backup = Path(folder) / "param-before.bin"
                _persist_param_transaction(
                    backup,
                    b"original",
                    b"candidate",
                    {"checks": {"verified": True}},
                    "20854",
                    0x0489991E,
                    True,
                )
                manifests.append(
                    (Path(folder) / "param-before.transaction.json").read_bytes()
                )

        self.assertEqual(manifests[0], manifests[1])

    def test_exact_saved_transaction_accepts_its_candidate_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, original, candidate, verification, transaction = \
                self.make_validation_bundle(folder)
            confirmation = transaction["files"]["candidate"]["sha256"].upper()

            validated = _validate_param_transaction(
                backup,
                original,
                candidate,
                verification,
                "20854",
                0x0489991E,
                True,
                confirmation,
            )

            self.assertEqual(validated, transaction)

    def test_wrong_or_incomplete_candidate_confirmation_is_rejected(self):
        confirmations = ("0" * 64, "abcd", "not-a-hash")
        for confirmation in confirmations:
            with self.subTest(confirmation=confirmation):
                with tempfile.TemporaryDirectory() as folder:
                    backup, original, candidate, verification, _ = \
                        self.make_validation_bundle(folder)

                    with self.assertRaisesRegex(ValueError, "confirmation"):
                        _validate_param_transaction(
                            backup,
                            original,
                            candidate,
                            verification,
                            "20854",
                            0x0489991E,
                            True,
                            confirmation,
                        )

    def test_changed_live_baseline_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, _, candidate, verification, transaction = \
                self.make_validation_bundle(folder)
            confirmation = transaction["files"]["candidate"]["sha256"]

            with self.assertRaisesRegex(ValueError, "saved baseline"):
                _validate_param_transaction(
                    backup,
                    b"different live PARAM bytes",
                    candidate,
                    verification,
                    "20854",
                    0x0489991E,
                    True,
                    confirmation,
                )

    def test_tampered_candidate_or_manifest_is_rejected(self):
        for artifact_name in (
                "param-before.candidate.bin",
                "param-before.transaction.json"):
            with self.subTest(artifact_name=artifact_name):
                with tempfile.TemporaryDirectory() as folder:
                    backup, original, candidate, verification, transaction = \
                        self.make_validation_bundle(folder)
                    (Path(folder) / artifact_name).write_bytes(b"tampered")
                    confirmation = transaction["files"]["candidate"]["sha256"]

                    with self.assertRaisesRegex(ValueError, "candidate|manifest"):
                        _validate_param_transaction(
                            backup,
                            original,
                            candidate,
                            verification,
                            "20854",
                            0x0489991E,
                            True,
                            confirmation,
                        )

    def test_missing_transaction_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, original, candidate, verification, transaction = \
                self.make_validation_bundle(folder)
            (Path(folder) / "param-before.transaction.json").unlink()
            confirmation = transaction["files"]["candidate"]["sha256"]

            with self.assertRaisesRegex(FileNotFoundError, "Missing PARAM transaction artifact"):
                _validate_param_transaction(
                    backup,
                    original,
                    candidate,
                    verification,
                    "20854",
                    0x0489991E,
                    True,
                    confirmation,
                )

    def test_existing_transaction_artifact_is_never_overwritten(self):
        names = (
            "param-before.bin",
            "param-before.candidate.bin",
            "param-before.transaction.json",
        )
        for existing_name in names:
            with self.subTest(existing_name=existing_name):
                with tempfile.TemporaryDirectory() as folder:
                    existing = Path(folder) / existing_name
                    existing.write_bytes(b"preserve this artifact")
                    backup = Path(folder) / "param-before.bin"

                    with self.assertRaisesRegex(FileExistsError, "Refusing to overwrite"):
                        _persist_param_transaction(
                            backup, b"original", b"candidate", {},
                            "20854", 0x0489991E, True)

                    self.assertEqual(existing.read_bytes(), b"preserve this artifact")
                    self.assertEqual([path.name for path in Path(folder).iterdir()], [existing_name])

    def test_partial_transaction_bundle_is_removed_after_write_failure(self):
        real_write = _write_exclusive_verified

        def fail_candidate(path, data):
            if ".candidate" in Path(path).name:
                raise OSError("candidate write failed")
            return real_write(path, data)

        with tempfile.TemporaryDirectory() as folder:
            backup = Path(folder) / "param-before.bin"
            with patch(
                    "edlclient.Library.Modules.init._write_exclusive_verified",
                    side_effect=fail_candidate):
                with self.assertRaisesRegex(OSError, "candidate write failed"):
                    _persist_param_transaction(
                        backup, b"original", b"candidate", {},
                        "20854", 0x0489991E, True)

            self.assertEqual(list(Path(folder).iterdir()), [])


class ParamResultArtifactTests(unittest.TestCase):
    def make_bundle(self, folder):
        backup = Path(folder) / "param-before.bin"
        original = b"baseline PARAM bytes"
        candidate = b"candidate PARAM bytes"
        verification = {"checks": {"verified": True}}
        transaction = _persist_param_transaction(
            backup,
            original,
            candidate,
            verification,
            "20854",
            0x0489991E,
            True,
        )
        return backup, candidate, verification, transaction

    def test_verified_readback_and_result_are_saved_exclusively(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, candidate, verification, transaction = self.make_bundle(folder)

            result = _persist_param_result(
                backup,
                transaction,
                outcome="verified",
                program_reported_success=True,
                readback=candidate,
                readback_matches_candidate=True,
                semantic_verification=verification,
                semantic_verification_passed=True,
            )
            readback_path, result_path = _result_paths(backup)
            saved_result = json.loads(result_path.read_text(encoding="utf-8"))
            manifest_path = Path(folder) / "param-before.transaction.json"

            self.assertEqual(readback_path.read_bytes(), candidate)
            self.assertEqual(saved_result, result)
            self.assertEqual(result["stage"], "post-write")
            self.assertEqual(result["outcome"], "verified")
            self.assertEqual(
                result["transaction_manifest"]["sha256"],
                hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            )

    def test_program_failure_receipt_does_not_invent_readback(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, _, _, transaction = self.make_bundle(folder)

            result = _persist_param_result(
                backup,
                transaction,
                outcome="program-reported-failure",
                program_reported_success=False,
            )
            readback_path, result_path = _result_paths(backup)

            self.assertFalse(readback_path.exists())
            self.assertTrue(result_path.is_file())
            self.assertFalse(result["checks"]["program_reported_success"])
            self.assertFalse(result["checks"]["readback_available"])
            self.assertIsNone(result["checks"]["readback_matches_candidate"])

    def test_result_is_deterministic_for_identical_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            backup, candidate, verification, transaction = self.make_bundle(folder)
            first = _build_param_result(
                backup,
                transaction,
                "verified",
                True,
                candidate,
                True,
                verification,
                True,
            )
            second = _build_param_result(
                backup,
                transaction,
                "verified",
                True,
                candidate,
                True,
                verification,
                True,
            )

            self.assertEqual(first, second)

    def test_existing_result_artifact_is_never_overwritten(self):
        for artifact_name in ("param-before.readback.bin", "param-before.result.json"):
            with self.subTest(artifact_name=artifact_name):
                with tempfile.TemporaryDirectory() as folder:
                    backup, _, _, _ = self.make_bundle(folder)
                    existing = Path(folder) / artifact_name
                    existing.write_bytes(b"preserve this result artifact")

                    with self.assertRaisesRegex(FileExistsError, "Refusing to overwrite"):
                        _ensure_param_result_paths_available(backup)

                    self.assertEqual(existing.read_bytes(), b"preserve this result artifact")

    def test_receipt_failure_preserves_verified_readback(self):
        real_write = _write_exclusive_verified

        def fail_receipt(path, data):
            if Path(path).name.endswith(".result.json"):
                raise OSError("result receipt write failed")
            return real_write(path, data)

        with tempfile.TemporaryDirectory() as folder:
            backup, candidate, verification, transaction = self.make_bundle(folder)
            with patch(
                    "edlclient.Library.Modules.init._write_exclusive_verified",
                    side_effect=fail_receipt):
                with self.assertRaisesRegex(OSError, "result receipt write failed"):
                    _persist_param_result(
                        backup,
                        transaction,
                        outcome="verified",
                        program_reported_success=True,
                        readback=candidate,
                        readback_matches_candidate=True,
                        semantic_verification=verification,
                        semantic_verification_passed=True,
                    )

            readback_path, result_path = _result_paths(backup)
            self.assertEqual(readback_path.read_bytes(), candidate)
            self.assertFalse(result_path.exists())


class OnePlusOpsVerificationTests(unittest.TestCase):
    def test_project_20854_delegates_expected_enable_and_disable_values(self):
        for enable, value in ((True, 0x3), (False, 0x0)):
            with self.subTest(enable=enable):
                wrapper = object.__new__(OnePlusModule)
                wrapper.ops_parm = Mock(project="20854")
                wrapper.ops_parm.verify_paired_edit.return_value = {"verified": True}

                result = wrapper.verify_ops_edit(b"original", b"patched", enable)

                self.assertEqual(result, {"verified": True})
                wrapper.ops_parm.verify_paired_edit.assert_called_once_with(
                    b"original", b"patched", 0x12C, 0x80, value)

    def test_other_projects_preserve_legacy_verification_behavior(self):
        wrapper = object.__new__(OnePlusModule)
        wrapper.ops_parm = Mock(project="20851")

        self.assertIsNone(wrapper.verify_ops_edit(b"original", b"patched", True))
        wrapper.ops_parm.verify_paired_edit.assert_not_called()


def unhex_static_key():
    return bytes.fromhex("3030304F6E65506C7573383138303030")


if __name__ == "__main__":
    unittest.main()
