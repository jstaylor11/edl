#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# (c) B.Kerler 2018-2024 under GPLv3 license
# If you use my code, make sure you refer to my name
#
# !!!!! If you use this code in commercial products, your product is automatically
# GPLv3 and has to be open sourced under GPLv3 as well. !!!!!

import logging
from functools import cached_property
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
                option = args[i].split("=")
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
                            self.ops.verify_ops_edit(paramdata.data, wdata, enable)
                        except ValueError as err:
                            self.error(f"PARAM candidate verification failed: {err}")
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
