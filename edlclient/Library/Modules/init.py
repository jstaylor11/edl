#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# (c) B.Kerler 2018-2024 under GPLv3 license
# If you use my code, make sure you refer to my name
#
# !!!!! If you use this code in commercial products, your product is automatically
# GPLv3 and has to be open sourced under GPLv3 as well. !!!!!

import hashlib
import hmac
import json
import logging
import os
from functools import cached_property
from pathlib import Path
from typing import Any

from edlclient.Library.utils import LogBase

# Optional device modules, None when the corresponding backend isn't available
generic: Any = None
oneplus: Any = None
xiaomi: Any = None
nothing: Any = None

try:
    from edlclient.Library.Modules.generic import generic
except ImportError as e:
    print(e)

try:
    from edlclient.Library.Modules.oneplus import oneplus
except ImportError as e:
    print(e)

try:
    from edlclient.Library.Modules.xiaomi import xiaomi
except ImportError as e:
    print(e)

try:
    from edlclient.Library.Modules.nothing import nothing
except ImportError as e:
    pass


def _transaction_paths(backup_path):
    backup = Path(backup_path)
    if not backup.is_absolute():
        raise ValueError("LE2117 PARAM backup path must be absolute")
    if not backup.parent.is_dir():
        raise ValueError(f"LE2117 PARAM backup directory does not exist: {backup.parent}")
    candidate = backup.with_name(backup.stem + ".candidate" + backup.suffix)
    manifest = backup.with_name(backup.stem + ".transaction.json")
    return backup, candidate, manifest


def _result_paths(backup_path):
    backup = Path(backup_path)
    readback = backup.with_name(backup.stem + ".readback" + backup.suffix)
    result = backup.with_name(backup.stem + ".result.json")
    return readback, result


def _write_exclusive_verified(path, data):
    target = Path(path)
    payload = bytes(data)
    created = False
    try:
        with target.open("xb") as output:
            created = True
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        if target.read_bytes() != payload:
            raise OSError(f"Verification failed after writing {target}")
    except Exception:
        if created:
            try:
                target.unlink()
            except OSError:
                pass
        raise
    return {
        "name": target.name,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def _build_param_transaction(backup_path, original, candidate, verification,
                             project, serial, enable):
    backup, candidate_path, _ = _transaction_paths(backup_path)
    readback_path, result_path = _result_paths(backup_path)
    original = bytes(original)
    candidate = bytes(candidate)
    return {
        "format": "oneplus-param-transaction-v2",
        "stage": "pre-write",
        "operation": "enable" if enable else "disable",
        "project": str(project),
        "sahara_serial_hex": f"0x{serial:08x}",
        "files": {
            "baseline": {
                "name": backup.name,
                "size": len(original),
                "sha256": hashlib.sha256(original).hexdigest(),
            },
            "candidate": {
                "name": candidate_path.name,
                "size": len(candidate),
                "sha256": hashlib.sha256(candidate).hexdigest(),
            },
        },
        "expected_outputs": {
            "readback": readback_path.name,
            "result": result_path.name,
        },
        "verification": verification,
    }


def _serialize_param_transaction(transaction):
    return (json.dumps(transaction, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _persist_param_transaction(backup_path, original, candidate, verification,
                               project, serial, enable):
    backup, candidate_path, manifest_path = _transaction_paths(backup_path)
    targets = (backup, candidate_path, manifest_path)
    existing = [str(path) for path in targets if path.exists()]
    if existing:
        raise FileExistsError("Refusing to overwrite PARAM transaction artifact: " + existing[0])

    original = bytes(original)
    candidate = bytes(candidate)
    transaction = _build_param_transaction(
        backup, original, candidate, verification, project, serial, enable)
    manifest_data = _serialize_param_transaction(transaction)

    created = []
    try:
        _write_exclusive_verified(backup, original)
        created.append(backup)
        _write_exclusive_verified(candidate_path, candidate)
        created.append(candidate_path)
        _write_exclusive_verified(manifest_path, manifest_data)
        created.append(manifest_path)
    except Exception:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        raise
    return transaction


def _validate_param_transaction(backup_path, original, candidate, verification,
                                project, serial, enable, confirmation):
    backup, candidate_path, manifest_path = _transaction_paths(backup_path)
    targets = (backup, candidate_path, manifest_path)
    missing = [str(path) for path in targets if not path.is_file()]
    if missing:
        raise FileNotFoundError("Missing PARAM transaction artifact: " + missing[0])

    original = bytes(original)
    candidate = bytes(candidate)
    if backup.read_bytes() != original:
        raise ValueError("Current PARAM data does not match the saved baseline")
    if candidate_path.read_bytes() != candidate:
        raise ValueError("Generated PARAM candidate does not match the saved candidate")

    expected = _build_param_transaction(
        backup, original, candidate, verification, project, serial, enable)
    if manifest_path.read_bytes() != _serialize_param_transaction(expected):
        raise ValueError("Saved PARAM transaction manifest is missing, altered, or non-canonical")

    expected_hash = expected["files"]["candidate"]["sha256"]
    supplied_hash = str(confirmation).strip().lower()
    if len(supplied_hash) != 64 or any(char not in "0123456789abcdef" for char in supplied_hash):
        raise ValueError("PARAM confirmation must be the complete candidate SHA-256")
    if not hmac.compare_digest(supplied_hash, expected_hash):
        raise ValueError("PARAM confirmation does not match the saved candidate SHA-256")
    return expected


def _ensure_param_result_paths_available(backup_path):
    readback_path, result_path = _result_paths(backup_path)
    existing = [str(path) for path in (readback_path, result_path) if path.exists()]
    if existing:
        raise FileExistsError("Refusing to overwrite PARAM result artifact: " + existing[0])
    return readback_path, result_path


def _build_param_result(backup_path, transaction, outcome, program_reported_success,
                        readback=None, readback_matches_candidate=None,
                        semantic_verification=None, semantic_verification_passed=None,
                        detail=None):
    _, _, manifest_path = _transaction_paths(backup_path)
    readback_path, _ = _result_paths(backup_path)
    manifest_data = _serialize_param_transaction(transaction)
    if semantic_verification_passed is None:
        semantic_verification_passed = semantic_verification is not None
    result = {
        "format": "oneplus-param-write-result-v1",
        "stage": "post-write",
        "outcome": outcome,
        "operation": transaction["operation"],
        "project": transaction["project"],
        "sahara_serial_hex": transaction["sahara_serial_hex"],
        "transaction_manifest": {
            "name": manifest_path.name,
            "size": len(manifest_data),
            "sha256": hashlib.sha256(manifest_data).hexdigest(),
        },
        "checks": {
            "program_reported_success": bool(program_reported_success),
            "readback_available": readback is not None,
            "readback_matches_candidate": readback_matches_candidate,
            "semantic_verification_passed": bool(semantic_verification_passed),
        },
    }
    if readback is not None:
        readback = bytes(readback)
        result["readback"] = {
            "name": readback_path.name,
            "size": len(readback),
            "sha256": hashlib.sha256(readback).hexdigest(),
        }
    if semantic_verification is not None:
        result["semantic_verification"] = semantic_verification
    if detail is not None:
        result["detail"] = str(detail)
    return result


def _persist_param_result(backup_path, transaction, outcome, program_reported_success,
                          readback=None, readback_matches_candidate=None,
                          semantic_verification=None, semantic_verification_passed=None,
                          detail=None):
    readback_path, result_path = _ensure_param_result_paths_available(backup_path)
    result = _build_param_result(
        backup_path,
        transaction,
        outcome,
        program_reported_success,
        readback,
        readback_matches_candidate,
        semantic_verification,
        semantic_verification_passed,
        detail,
    )
    if readback is not None:
        _write_exclusive_verified(readback_path, readback)
    _write_exclusive_verified(result_path, _serialize_param_transaction(result))
    return result


class modules(metaclass=LogBase):
    __logger: logging.Logger
    def __init__(self, fh, serial: int, supported_functions, loglevel, devicemodel: str, args):
        self.fh = fh
        self.args = args
        self.serial = serial
        self.error = self.__logger.error
        self.info = self.__logger.info
        self.supported_functions = supported_functions
        self.__logger.setLevel(loglevel)
        if loglevel == logging.DEBUG:
            logfilename = "log.txt"
            fh = logging.FileHandler(logfilename)
            self.__logger.addHandler(fh)
        self.options = {}
        self.devicemodel = devicemodel

    @cached_property
    def generic(self):
        try:
            return generic(fh=self.fh, serial=self.serial, args=self.args, loglevel=self.__logger.level)
        except Exception as e:
            self.error(e)
            return None

    @cached_property
    def ops(self):
        try:
            return oneplus(fh=self.fh, projid=self.devicemodel, serial=self.serial, loglevel=self.__logger.level,
                           supported_functions=self.supported_functions, args=self.args)
        except Exception as e:
            self.error(e)
            return None

    @cached_property
    def xiaomi(self):
        try:
            return xiaomi(fh=self.fh)
        except Exception as e:
            self.error(e)
            return None

    def addpatch(self):
        if self.ops is not None:
            return self.ops.addpatch()
        return ""

    def addprogram(self):
        if self.ops is not None:
            return self.ops.addprogram()
        return ""

    def edlauth(self):
        if self.xiaomi is not None:
            return self.xiaomi.edl_auth()
        return True

    def writeprepare(self):
        if self.ops is not None:
            return self.ops.run()
        return True

    def _record_param_result(self, backup_path, transaction, **result):
        try:
            _persist_param_result(backup_path, transaction, **result)
        except (OSError, TypeError, ValueError) as err:
            self.error(f"PARAM result artifacts were not saved: {err}")
            return False
        return True

    def run(self, command, args):
        args = args.split(",")
        options = {}
        for i in range(len(args)):
            if "=" in args[i]:
                option = args[i].split("=", 1)
                if len(option) > 1:
                    options[option[0]] = option[1]
            else:
                options[args[i]] = True
        if command == "":
            print("Valid commands are:\noemunlock, ops\n")
            return False
        if self.generic is not None and command == "oemunlock":
            if "enable" in options:
                enable = True
            elif "disable" in options:
                enable = False
            else:
                self.error("Unknown mode given. Available are: enable, disable.")
                return False
            return self.generic.oem_unlock(enable)
        elif self.ops is not None and command == "ops":
            if self.devicemodel is not None:
                partition = "param"
                if "enable" in options:
                    enable = True
                elif "disable" in options:
                    enable = False
                else:
                    self.error("Unknown mode given. Available are: enable, disable.")
                    return False
                backup_path = options.get("backup")
                confirmation = options.get("confirm")
                if self.devicemodel == "20854" and not backup_path:
                    self.error("Project 20854 requires backup=<absolute path> before a PARAM write")
                    return False
                res = self.fh.detect_partition(self.args, partition)
                if res[0]:
                    lun = res[1]
                    rpartition = res[2]
                    paramdata = self.fh.cmd_read_buffer(lun, rpartition.sector, rpartition.sectors, False)
                    if paramdata.data == b"":
                        self.error("Error on reading param partition.")
                        return False
                    try:
                        wdata = self.ops.enable_ops(paramdata.data, enable, self.devicemodel, self.serial)
                    except ValueError as err:
                        self.error(f"PARAM validation failed: {err}")
                        return False
                    if wdata is not None:
                        if bytes(wdata) == bytes(paramdata.data):
                            self.error("PARAM data is unchanged; refusing to write it back")
                            return False
                        try:
                            verification = self.ops.verify_ops_edit(paramdata.data, wdata, enable)
                        except ValueError as err:
                            self.error(f"PARAM candidate verification failed: {err}")
                            return False
                        if self.devicemodel == "20854":
                            if verification is None:
                                self.error("PARAM candidate verifier is unavailable for project 20854")
                                return False
                            try:
                                if confirmation:
                                    transaction = _validate_param_transaction(
                                        backup_path, paramdata.data, wdata, verification,
                                        self.devicemodel, self.serial, enable, confirmation)
                                    _ensure_param_result_paths_available(backup_path)
                                else:
                                    transaction = _persist_param_transaction(
                                        backup_path, paramdata.data, wdata, verification,
                                        self.devicemodel, self.serial, enable)
                                    candidate_hash = transaction["files"]["candidate"]["sha256"]
                                    self.info(
                                        "PARAM transaction prepared; no device write attempted. "
                                        f"Review the artifacts, then rerun with confirm={candidate_hash}")
                                    return True
                            except (OSError, TypeError, ValueError) as err:
                                if confirmation:
                                    self.error(f"PARAM transaction confirmation failed: {err}")
                                else:
                                    self.error(f"PARAM transaction artifacts were not saved: {err}")
                                return False
                        if not self.ops.run():
                            self.error("OnePlus write preparation failed")
                            return False
                        if not self.fh.cmd_program_buffer(lun, rpartition.sector, wdata, False):
                            self.error("Error on writing param partition")
                            if self.devicemodel == "20854" and not self._record_param_result(
                                    backup_path,
                                    transaction,
                                    outcome="program-reported-failure",
                                    program_reported_success=False):
                                return False
                            return False
                        readback = self.fh.cmd_read_buffer(
                            lun, rpartition.sector, rpartition.sectors, False)
                        readback_data = getattr(readback, "data", b"")
                        if readback_data == b"":
                            self.error("PARAM write reported success, but readback failed")
                            if self.devicemodel == "20854" and not self._record_param_result(
                                    backup_path,
                                    transaction,
                                    outcome="readback-unavailable",
                                    program_reported_success=True):
                                return False
                            return False
                        if bytes(readback_data) != bytes(wdata):
                            self.error(
                                "PARAM write reported success, but exact readback verification failed")
                            if self.devicemodel == "20854" and not self._record_param_result(
                                    backup_path,
                                    transaction,
                                    outcome="readback-mismatch",
                                    program_reported_success=True,
                                    readback=readback_data,
                                    readback_matches_candidate=False):
                                return False
                            return False
                        try:
                            readback_verification = self.ops.verify_ops_edit(
                                paramdata.data, readback_data, enable)
                        except ValueError as err:
                            self.error(
                                f"PARAM write reported success, but readback validation failed: {err}")
                            if self.devicemodel == "20854" and not self._record_param_result(
                                    backup_path,
                                    transaction,
                                    outcome="semantic-validation-failed",
                                    program_reported_success=True,
                                    readback=readback_data,
                                    readback_matches_candidate=True,
                                    semantic_verification_passed=False,
                                    detail=err):
                                return False
                            return False
                        if self.devicemodel == "20854" and readback_verification != verification:
                            self.error(
                                "PARAM write reported success, but readback verification changed")
                            if not self._record_param_result(
                                    backup_path,
                                    transaction,
                                    outcome="semantic-verification-mismatch",
                                    program_reported_success=True,
                                    readback=readback_data,
                                    readback_matches_candidate=True,
                                    semantic_verification=readback_verification,
                                    semantic_verification_passed=False):
                                return False
                            return False
                        if self.devicemodel == "20854" and not self._record_param_result(
                                backup_path,
                                transaction,
                                outcome="verified",
                                program_reported_success=True,
                                readback=readback_data,
                                readback_matches_candidate=True,
                                semantic_verification=readback_verification,
                                semantic_verification_passed=True):
                            return False
                        self.info("Successfully set and verified mode")
                        return True
                    else:
                        self.error("No param info generated, did you provide the devicemodel ?")
                        return False
                else:
                    fpartitions = res[1]
                    self.error(f"Error: Couldn't detect partition: {partition}\nAvailable partitions:")
                    for lun in fpartitions:
                        for rpartition in fpartitions[lun]:
                            if self.args["--memory"].lower() == "emmc":
                                self.error("\t" + rpartition)
                            else:
                                self.error(lun + ":\t" + rpartition)
            else:
                self.error("A devicemodel is needed for this command")
        return False
