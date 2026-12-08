#
#  GSC-18128-1, "Core Flight Executive Version 6.7"
#
#  Copyright (c) 2006-2019 United States Government as represented by
#  the Administrator of the National Aeronautics and Space Administration.
#  All Rights Reserved.
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#
# !/usr/bin/env python3
#
import csv
import pickle
import shlex
import subprocess
import sys
from pathlib import Path

from PyQt5.QtWidgets import (QApplication, QDialog, QHeaderView, QLabel,
                             QLineEdit, QMessageBox, QPushButton,
                             QTableWidgetItem)

import network_config
from MiniCmdUtil import MiniCmdUtil, gs_instance
from UiCommandsystemdialog import UiCommandsystemdialog

# ../cFS/tools/cFS-GroundSystem/Subsystems/cmdGui/
ROOTDIR = Path(sys.argv[0]).resolve().parent
HANDCRAFT_DEFAULT_PORT = 1234  # satellite TC port, when command-pages.txt has none


class CommandSystem(QDialog, UiCommandsystemdialog):

    #
    # Init the class
    #
    def __init__(self):
        super().__init__()
        self.setupUi(self)
        self.setWindowTitle(gs_instance.title(self.windowTitle()))
        self.move(800, 100)
        self.mcu = None
        self.target_ip = None
        self._add_target_ip_controls()

    #
    # TC target IP: one address for every command sent from this window and the
    # command pages it opens. Changed here, saved to network-config.ini, and read
    # back the next time the Command System starts.
    #
    def _add_target_ip_controls(self):
        layout = self.horizontal_layout_2
        layout.removeItem(layout.itemAt(0))  # the fixed spacer left of "Available Pages"
        self.layout_widget_3.setGeometry(30, 60, 701, 33)  # line up with the table

        self.lbl_target_ip = QLabel("TC Target IP:", self.layout_widget_3)
        self.edit_target_ip = QLineEdit(self.layout_widget_3)
        self.edit_target_ip.setMaximumWidth(140)
        self.edit_target_ip.setPlaceholderText("e.g. 192.168.0.20")
        self.edit_target_ip.setToolTip(
            "IPv4 address commands are sent to (saved to "
            f"{network_config.config_path()})")
        self.btn_target_ip = QPushButton("Apply", self.layout_widget_3)
        self.btn_target_ip.clicked.connect(self.apply_target_ip)
        self.btn_handcraft = QPushButton("Handcraft TC", self.layout_widget_3)
        self.btn_handcraft.setToolTip(
            "Type every SPP field in hex and send it to the TC target IP")
        self.btn_handcraft.setAutoDefault(False)
        self.btn_handcraft.clicked.connect(self.open_handcraft)
        self.btn_file_relay = QPushButton("Data", self.layout_widget_3)
        self.btn_file_relay.setToolTip(
            "Send a file to the satellite, or ask for a file on board (TC target IP)")
        self.btn_file_relay.setAutoDefault(False)
        self.btn_file_relay.clicked.connect(self.open_file_relay)
        for pos, widget in enumerate(
                (self.lbl_target_ip, self.edit_target_ip, self.btn_target_ip,
                 self.btn_handcraft, self.btn_file_relay)):
            layout.insertWidget(pos, widget)

        # Enter in the IP field applies it (and must not hit Close).
        for button in self.button_box.buttons():
            button.setAutoDefault(False)
            button.setDefault(False)
        self.btn_target_ip.setDefault(True)

    #
    # 'Handcraft TC' button: a page where every SPP field is typed in hex
    #
    def open_handcraft(self):
        return self._open_tool("HandcraftCommand.py", "Handcraft TC")

    #
    # 'Data' button: file uplink (automatic) and downlink START
    #
    def open_file_relay(self):
        return self._open_tool("FileRelayCommand.py", "Data")

    def _open_tool(self, script_name, title):
        host = self.target_ip or "127.0.0.1"
        ports = globals().get("cmdPagePort") or []
        port = ports[0] if ports else HANDCRAFT_DEFAULT_PORT
        script = Path(__file__).resolve().parent / script_name
        cmd_args = [sys.executable or "python3", str(script),
                    f"--host={host}", f"--port={port}"]
        print(f"{title} -> {host}:{port}")
        return subprocess.Popen(cmd_args)

    def set_target_ip(self, ip):
        """Shows ip and uses it for every command page row (and its quick button)."""
        self.target_ip = ip
        self.edit_target_ip.setText(ip)
        for row in range(self.tbl_cmd_sys.rowCount()):
            item = self.tbl_cmd_sys.item(row, 2)
            if item is not None:
                item.setText(ip)

    def load_saved_target_ip(self, file_default=None):
        """At start: the saved IP (network-config.ini) wins over command-pages.txt.
        Without one, the table keeps the file's addresses and the field shows
        file_default (the first page's address)."""
        saved_ip = network_config.load_tc_target_ip()
        if saved_ip:
            self.set_target_ip(saved_ip)
            print(f"TC target IP {saved_ip} (from {network_config.config_path()})")
        elif file_default:
            self.target_ip = file_default
            self.edit_target_ip.setText(file_default)
        return self.target_ip

    def apply_target_ip(self):
        text = self.edit_target_ip.text().strip()
        try:
            ip = network_config.validate_ip(text)
        except ValueError:
            QMessageBox.warning(self, "TC Target IP",
                                f"Not a valid IPv4 address: '{text}'")
            self.edit_target_ip.setText(self.target_ip or "")
            return
        self.set_target_ip(ip)
        try:
            path = network_config.save_tc_target_ip(ip)
        except OSError as exc:
            QMessageBox.warning(
                self, "TC Target IP",
                f"Using {ip} for now, but it could not be saved to "
                f"{network_config.config_path()}:\n{exc}")
            return
        print(f"TC target IP set to {ip} (saved to {path})")

    #
    # Processes 'Display Page' button
    #
    def process_button_generic(self, idx):
        if cmd_page_is_valid[idx]:
            pkt_id = self.tbl_cmd_sys.item(idx, 1).text()
            address = self.tbl_cmd_sys.item(idx, 2).text()
            launch_string = (
                f'python3 {ROOTDIR}/{cmdClass[idx]} '  # each page its own class (Schedule App has its own window)
                f'--title=\"{cmdPageDesc[idx]}\" --pktid={pkt_id} '
                f'--file={cmdPageDefFile[idx]} --address=\"{address}\" '
                f'--port={cmdPagePort[idx]} --endian={cmdPageEndian[idx]}')
            cmd_args = shlex.split(launch_string)
            subprocess.Popen(cmd_args)

    #
    # Determines if command requires parameters
    #
    @staticmethod
    def check_params(idx):
        pickle_file = f'{ROOTDIR}/ParameterFiles/{quick_param[idx]}'
        try:
            with open(pickle_file, 'rb') as pickle_obj:
                param_names = pickle.load(pickle_obj)[1]
            return len(param_names) > 0
        except IOError:
            return False

    #
    # Processes quick button
    #
    def process_quick_button(self, idx):
        if cmd_page_is_valid[idx] and quick_indices[idx] >= 0:
            q_idx = quick_indices[idx]
            pkt_id = self.tbl_cmd_sys.item(idx, 1).text()
            address = self.tbl_cmd_sys.item(idx, 2).text()

            # if requires parameters
            if self.check_params(q_idx):
                launch_string = (
                    f'python3 {ROOTDIR}/Parameter.py '
                    f'--title=\"{subsys[q_idx]}\" '
                    f'--descrip=\"{quick_cmd[q_idx]}\" '
                    f'--idx={idx} --host=\"{address}\" '
                    f'--port={quick_port[q_idx]} '
                    f'--pktid={pkt_id} --endian={quick_endian[q_idx]} '
                    f'--cmdcode={quick_code[q_idx]} --file={quick_param[q_idx]}')
                cmd_args = shlex.split(launch_string)
                subprocess.Popen(cmd_args)
            # if doesn't require parameters
            else:
                self.mcu = MiniCmdUtil(address, quick_port[q_idx],
                                       quick_endian[q_idx], pkt_id,
                                       quick_code[q_idx])
                send_success = self.mcu.send_packet()
                print("Command sent successfully:", send_success)
            #     launch_string = (
            #         f'{ROOTDIR.parent}/cmdUtil/cmdUtil '
            #         f'--host=\"{address}\" --port={quickPort[q_idx]} '
            #         f'--pktid={pkt_id} --endian={quickEndian[q_idx]} '
            #         f'--cmdcode={quickCode[q_idx]}')

    def closeEvent(self, event):
        if self.mcu:
            self.mcu.mm.close()
        super().closeEvent(event)


#
# Main
#
if __name__ == '__main__':

    #
    # Set defaults for the arguments
    #
    cmd_def_file = "command-pages.txt"

    #
    # Init the QT application and the telemetry dialog class
    #
    app = QApplication(sys.argv)
    command = CommandSystem()
    tbl = command.tbl_cmd_sys

    #
    # Read in the contents of the telemetry packet definition
    #
    cmd_page_is_valid, cmdPageDesc, cmdPageDefFile, cmdPageAppid, \
    cmdPageEndian, cmdClass, cmdPageAddress, cmdPagePort = ([] for _ in range(8))

    i = 0

    with open(f"{ROOTDIR}/{cmd_def_file}") as cmdfile:
        reader = csv.reader(cmdfile, skipinitialspace=True)
        for cmdRow in reader:
            try:
                if not cmdRow[0].startswith('#'):
                    cmd_page_is_valid.append(True)
                    cmdPageDesc.append(cmdRow[0])
                    cmdPageDefFile.append(cmdRow[1])
                    cmdPageAppid.append(int(cmdRow[2], 16))
                    cmdPageEndian.append(cmdRow[3])
                    cmdClass.append(cmdRow[4])
                    cmdPageAddress.append(cmdRow[5])
                    cmdPagePort.append(int(cmdRow[6]))
                    i += 1
            except IndexError as e:
                full_err = repr(e)
                err_name = full_err[:full_err.index('(')]
                print(f"{err_name}:", e)
                print(("This could be due to improper formatting in "
                       "command-pages.txt.\nThis is a common error "
                       "caused by blank lines in command-pages.txt"))
    #
    # Mark the remaining values as invalid
    #
    for _ in range(i, 22):
        cmdPageAppid.append(0)
        cmd_page_is_valid.append(False)

    #
    # Read in contents of quick button definition file
    #
    quick_def_file = 'quick-buttons.txt'
    subsys, subsys_file, quick_cmd, quick_code, quick_pkt_id, \
    quick_endian, quick_address, quick_port, quick_param, \
    quick_indices = ([] for _ in range(10))

    with open(f'{ROOTDIR}/{quick_def_file}') as subFile:
        reader = csv.reader(subFile)
        for fileRow in reader:
            if not fileRow[0].startswith('#'):
                subsys.append(fileRow[0])
                subsys_file.append(fileRow[1])
                quick_cmd.append(fileRow[2].strip())
                quick_code.append(fileRow[3].strip())
                quick_pkt_id.append(fileRow[4].strip())
                quick_endian.append(fileRow[5].strip())
                quick_address.append(fileRow[6].strip())
                quick_port.append(fileRow[7].strip())
                quick_param.append(fileRow[8].strip())

    #
    # fill the data fields on the page
    #
    for k, desc in enumerate(cmdPageDesc):
        if cmd_page_is_valid[k]:
            tbl.insertRow(k)
            for col, text in enumerate(
                    (desc, hex(cmdPageAppid[k]), cmdPageAddress[k])):
                tbl_item = QTableWidgetItem(text)
                tbl.setItem(k, col, tbl_item)
            tbl_btn = QPushButton("Display Page")
            tbl_btn.clicked.connect(
                lambda _, x=k: command.process_button_generic(x))
            tbl.setCellWidget(k, 3, tbl_btn)
            quick_idx = -1
            try:
                quick_idx = subsys.index(desc)
            except ValueError:
                pass  # Ignore quick button
            else:
                quick_btn = QPushButton(quick_cmd[quick_idx])
                quick_btn.clicked.connect(
                    lambda _, x=k: command.process_quick_button(x))
                tbl.setCellWidget(k, 4, quick_btn)
            quick_indices.append(quick_idx)
    tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
    tbl.horizontalHeader().setStretchLastSection(True)

    #
    # TC target IP saved last time (network-config.ini) wins over the addresses
    # in command-pages.txt. Without a saved one the file's addresses stay as they
    # are, and the field shows the first one.
    #
    command.load_saved_target_ip(cmdPageAddress[0] if cmdPageAddress else None)

    #
    # Display the page
    #
    command.show()
    command.raise_()
    print('Command System started.')
    sys.exit(app.exec_())
