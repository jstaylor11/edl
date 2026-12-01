#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# (c) B.Kerler 2018-2024 under GPLv3 license
# If you use my code, make sure you refer to my name
#
# !!!!! If you use this code in commercial products, your product is automatically
# GPLv3 and has to be open sourced under GPLv3 as well. !!!!!

import hashlib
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


def _persist_param_transaction(backup_path, original, candidate, verification,
                               project, serial, enable):
    backup, candidate_path, manifest_path = _transaction_paths(backup_path)
    targets = (backup, candidate_path, manifest_path)
    existing = [str(path) for path in targets if path.exists()]
    if existing:
        raise FileExistsError("Refusing to overwrite PARAM transaction artifact: " + existing[0])

    original = bytes(original)
    candidate = bytes(candidate)
    original_file = {
        "name": backup.name,
        "size": len(original),
        "sha256": hashlib.sha256(original).hexdigest(),
    }
    candidate_file = {
        "name": candidate_path.name,
        "size": len(candidate),
        "sha256": hashlib.sha256(candidate).hexdigest(),
    }
    transaction = {
        "format": "oneplus-param-transaction-v1",
        "operation": "enable" if enable else "disable",
        "project": str(project),
        "sahara_serial_hex": f"0x{serial:08x}",
        "files": {
            "baseline": original_file,
            "candidate": candidate_file,
        },
        "verification": verification,
    }
    manifest_data = (json.dumps(transaction, indent=2, sort_keys=True) + "\n").encode("utf-8")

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
                                _persist_param_transaction(
                                    backup_path, paramdata.data, wdata, verification,
                                    self.devicemodel, self.serial, enable)
                            except (OSError, TypeError, ValueError) as err:
                                self.error(f"PARAM transaction artifacts were not saved: {err}")
                                return False
                        if not self.ops.run():
                            self.error("OnePlus write preparation failed")
                            return False
                        if not self.fh.cmd_program_buffer(lun, rpartition.sector, wdata, False):
                            self.error("Error on writing param partition")
                            return False
                        readback = self.fh.cmd_read_buffer(
                            lun, rpartition.sector, rpartition.sectors, False)
                        readback_data = getattr(readback, "data", b"")
                        if readback_data == b"":
                            self.error("PARAM write reported success, but readback failed")
                            return False
                        if bytes(readback_data) != bytes(wdata):
                            self.error(
                                "PARAM write reported success, but exact readback verification failed")
                            return False
                        try:
                            self.ops.verify_ops_edit(paramdata.data, readback_data, enable)
                        except ValueError as err:
                            self.error(
                                f"PARAM write reported success, but readback validation failed: {err}")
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
