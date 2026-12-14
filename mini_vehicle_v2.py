import argparse
import csv
import os
import shutil
import struct
import subprocess
import time
import can
from datetime import datetime
from pathlib import Path

PIPE_NAME = r"\\.\pipe\mini_vehicle_can"
CHANNEL = "mini_vehicle_ecus"
FRAME_COUNT = 60

# Time between messages for each CAN ID
PERIOD = {
    0x100: 0.50,
    0x110: 0.100,
    0x200: 0.50,
    0x300: 0.200
}

# Three simulated vehicle ECUs
ECU = {
    0x100: "Powertrain ECU",
    0x110: "Powertrain ECU",
    0x200: "Chassis ECU",
    0x300: "Electrical ECU"
}

CHECKED_IDS = (0x100, 0x200)


# Create the PCAP file header
def pcap_header():
    return struct.pack(
        "<IHHIIII",
        0xA1B2C3D4, 2, 4, 0, 0, 65535, 227
    )


# Convert CAN messages into PCAP packets for Wireshark
def pcap_packet(message):

    if message.is_extended_id or message.is_remote_frame:
        raise ValueError(
            "Only standard 11-bit CAN data frames are supported."
        )

    can_id = message.arbitration_id
    data = bytes(message.data)

    if not 0 <= can_id <= 0x7FF or len(data) > 8:
        raise ValueError("Invalid classic 11-bit CAN message")

    frame = struct.pack(">I", can_id)
    frame += bytes([len(data), 0, 0, 0])
    frame += data.ljust(8, b"\x00")

    timestamp = message.timestamp or time.time()
    seconds = int(timestamp)
    micros = int((timestamp - seconds) * 1_000_000)

    return struct.pack(
        "<IIII", seconds, micros, 16, 16
    ) + frame


# Simulate vehicle operating conditions
def driving_scenario(progress):

    if progress < 0.15:
        phase, speed, throttle, brake = "IDLE", 0.0, 0, 0

    elif progress < 0.45:
        phase = "ACCELERATE"
        fraction = (progress - 0.15) / 0.30
        speed, throttle, brake = 60 * fraction, 45, 0

    elif progress < 0.70:
        phase, speed, throttle, brake = "CRUISE", 60.0, 25, 0

    elif progress < 0.90:
        phase = "BRAKE"
        fraction = (progress - 0.70) / 0.20
        speed, throttle, brake = 60 * (1 - fraction), 0, 60

    else:
        phase, speed, throttle, brake = "IDLE", 0.0, 0, 0

    rpm = round(800 + speed * 35)

    return {
        "phase": phase,
        "rpm": rpm,
        "coolant_c": round(75 + 12 * progress),
        "throttle_percent": throttle,
        "speed_kmh": round(speed, 1),
        "brake_percent": brake,
        "battery_v": round(12.5 + 0.4 * progress, 1),
        "ignition": 1
    }


# Calculate an application-level checksum
def checksum(can_id, first_seven_bytes):

    return (
        -sum(first_seven_bytes)
        - (can_id & 0xFF)
        - (can_id >> 8)
    ) & 0xFF


# Convert vehicle measurements into CAN data bytes
def encode(can_id, values, counter):

    data = bytearray(8)

    if can_id == 0x100:
        struct.pack_into(
            "<H", data, 0, round(values["rpm"] / 0.25)
        )
        data[2] = values["coolant_c"] + 40

    elif can_id == 0x110:
        data[0] = round(values["throttle_percent"] / 0.5)

    elif can_id == 0x200:
        struct.pack_into(
            "<H", data, 0, round(values["speed_kmh"] / 0.1)
        )
        data[2] = values["brake_percent"]

    elif can_id == 0x300:
        data[0] = round(values["battery_v"] / 0.1)
        data[1] = values["ignition"]

    else:
        raise ValueError(f"Unknown CAN ID: 0x{can_id:03X}")

    # Add rolling counter and checksum
    if can_id in CHECKED_IDS:
        data[6] = counter & 0x0F
        data[7] = checksum(can_id, data[:7])

    return data


# Decode received CAN data into vehicle measurements
def decode(can_id, data):

    if can_id == 0x100:
        return {
            "rpm": struct.unpack_from("<H", data, 0)[0] * 0.25,
            "coolant_c": data[2] - 40
        }

    if can_id == 0x110:
        return {
            "throttle_percent": data[0] * 0.5
        }

    if can_id == 0x200:
        return {
            "speed_kmh": struct.unpack_from("<H", data, 0)[0] * 0.1,
            "brake_percent": data[2]
        }

    if can_id == 0x300:
        return {
            "battery_v": data[0] * 0.1,
            "ignition": data[1]
        }

    return {}


# Monitor incoming CAN messages and detect errors
class Monitor:

    def __init__(self, writer, events_file):

        self.writer = writer
        self.events_file = events_file
        self.last_seen = {}
        self.last_counter = {}
        self.missing_reported = set()
        self.frame_count = 0
        self.error_count = 0

    # Record detected errors
    def event(self, severity, can_id, text):

        stamp = datetime.now().astimezone().isoformat(
            timespec="milliseconds"
        )

        self.writer.writerow([
            stamp,
            severity,
            f"0x{can_id:03X}",
            text
        ])

        self.events_file.flush()

        if severity == "ERROR":
            self.error_count += 1

            print(
                f"  [ERROR] 0x{can_id:03X}: {text}",
                flush=True
            )

    # Receive and validate a CAN message
    def receive(self, message):

        now = time.monotonic()
        can_id = message.arbitration_id

        self.frame_count += 1

        # Check CAN identifier
        if can_id not in PERIOD:
            self.event(
                "ERROR", can_id, "Unexpected CAN identifier"
            )
            return {}

        # Check data length
        if len(message.data) != 8:
            self.event(
                "ERROR", can_id, "Wrong data length"
            )
            return {}

        # Check message timing
        previous = self.last_seen.get(can_id)

        if previous is not None:
            if now - previous > 2.5 * PERIOD[can_id]:
                if can_id not in self.missing_reported:
                    self.event(
                        "ERROR", can_id, "Late CAN message"
                    )

        self.last_seen[can_id] = now
        self.missing_reported.discard(can_id)

        # Check checksum and rolling counter
        if can_id in CHECKED_IDS:

            if message.data[7] != checksum(
                can_id, message.data[:7]
            ):
                self.event(
                    "ERROR",
                    can_id,
                    "Incorrect application checksum"
                )

            current = message.data[6] & 0x0F

            if can_id in self.last_counter:
                expected = (
                    self.last_counter[can_id] + 1
                ) % 16

                if current != expected:
                    self.event(
                        "ERROR",
                        can_id,
                        "Unexpected rolling counter"
                    )

            self.last_counter[can_id] = current

        # Decode vehicle measurements
        measurements = decode(can_id, message.data)

        # Define acceptable signal ranges
        limits = {
            "rpm": (0, 3500),
            "coolant_c": (0, 105),
            "throttle_percent": (0, 100),
            "speed_kmh": (0, 100),
            "brake_percent": (0, 100),
            "battery_v": (10, 16),
            "ignition": (0, 1)
        }

        # Check measurement limits
        for name, value in measurements.items():

            low, high = limits[name]

            if not low <= value <= high:
                self.event(
                    "ERROR",
                    can_id,
                    f"{name} out of range: {value}"
                )

        return measurements

    # Detect missing or delayed CAN messages
    def check_missing(self):

        now = time.monotonic()

        for can_id, last in self.last_seen.items():

            if (
                now - last > 2.5 * PERIOD[can_id]
                and can_id not in self.missing_reported
            ):

                self.event(
                    "ERROR",
                    can_id,
                    "Missing or delayed CAN message"
                )

                self.missing_reported.add(can_id)


# Establish live connection with Wireshark
def connect_live_pipe():

    import pywintypes
    import win32file
    import win32pipe

    wireshark_path = "C:\Program Files\Wireshark\Wireshark.exe"

    pipe = win32pipe.CreateNamedPipe(
        PIPE_NAME,
        win32pipe.PIPE_ACCESS_OUTBOUND,
        win32pipe.PIPE_TYPE_BYTE
        | win32pipe.PIPE_READMODE_BYTE
        | win32pipe.PIPE_WAIT,
        1,
        65536,
        65536,
        0,
        None
    )

    try:
        print(
            "Opening Wireshark and waiting for live capture...",
            flush=True
        )

        subprocess.Popen([
            wireshark_path,
            "-k",
            "-i",
            PIPE_NAME
        ])

        try:
            win32pipe.ConnectNamedPipe(pipe, None)

        except pywintypes.error as error:
            if error.winerror != 535:
                raise

        win32file.WriteFile(pipe, pcap_header())

        print(
            "Connected! Wireshark should show CAN frames live.\n",
            flush=True
        )

        return pipe

    except Exception:
        win32file.CloseHandle(pipe)
        raise


# Run the complete mini-vehicle simulation
def run(frames=FRAME_COUNT, live=True, faults=False):

    if frames < 1:
        raise ValueError("--frames must be at least 1")

    expected_seconds = frames / sum(
        1 / period for period in PERIOD.values()
    )

    log_directory = (
        Path(__file__).resolve().parent
        / "logs"
        / ("faults" if faults else "normal")
    )

    log_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    pipe = None
    buses = {}
    receiver = None
    log_writer = None
    blf_writer = None

    try:
        # Start Wireshark live capture
        if live:
            pipe = connect_live_pipe()

        # Create three simulated ECUs
        for name in (
            "Powertrain ECU",
            "Chassis ECU",
            "Electrical ECU"
        ):
            buses[name] = can.Bus(
                interface="virtual",
                channel=CHANNEL
            )

        # Create the monitoring receiver
        receiver = can.Bus(
            interface="virtual",
            channel=CHANNEL
        )

        # Create log files
        log_writer = can.CanutilsLogWriter(
            str(log_directory / "vehicle.log"),
            channel="vcan0"
        )

        blf_writer = can.BLFWriter(
            str(log_directory / "vehicle.blf")
        )

        with open(
            log_directory / "events.csv",
            "w",
            newline="",
            encoding="utf-8"
        ) as events_file:

            writer = csv.writer(events_file)

            writer.writerow([
                "timestamp",
                "severity",
                "can_id",
                "description"
            ])

            monitor = Monitor(writer, events_file)

            next_due = {
                can_id: 0.0 for can_id in PERIOD
            }

            counters = {
                0x100: -1,
                0x200: -1
            }

            previous_phase = None
            engine_skipped = 0
            checksum_corrupted = False
            sent_count = 0

            start = time.monotonic()

            print(
                f"Starting {frames}-frame drive with 3 virtual ECUs...",
                flush=True
            )

            # Main simulation loop
            while sent_count < frames:

                elapsed = time.monotonic() - start

                can_id = min(
                    next_due,
                    key=next_due.get
                )

                scheduled_time = next_due[can_id]

                # Wait until next message is due
                if elapsed < scheduled_time:

                    time.sleep(
                        min(scheduled_time - elapsed, 0.02)
                    )

                    monitor.check_missing()
                    continue

                next_due[can_id] += PERIOD[can_id]

                progress = min(
                    scheduled_time / expected_seconds,
                    1.0
                )

                values = driving_scenario(progress)

                # Display current driving stage
                if values["phase"] != previous_phase:

                    previous_phase = values["phase"]

                    print(
                        f"--- {previous_phase} ---",
                        flush=True
                    )

                # Fault 1: Skip three Powertrain messages
                if (
                    faults
                    and can_id == 0x100
                    and 0.35 <= progress < 0.90
                    and engine_skipped < 3
                ):

                    engine_skipped += 1

                    print(
                        "  [INJECTED] Omitted Powertrain 0x100 frame",
                        flush=True
                    )

                    continue

                # Increase rolling counter
                if can_id in counters:

                    counters[can_id] = (
                        counters[can_id] + 1
                    ) % 16

                # Encode CAN data
                payload = encode(
                    can_id,
                    values,
                    counters.get(can_id, 0)
                )

                # Fault 2: Corrupt Chassis checksum
                if (
                    faults
                    and can_id == 0x200
                    and progress >= 0.75
                    and not checksum_corrupted
                ):

                    payload[7] ^= 1
                    checksum_corrupted = True

                    print(
                        "  [INJECTED] Incorrect Chassis 0x200 checksum",
                        flush=True
                    )

                # Create CAN message
                frame = can.Message(
                    arbitration_id=can_id,
                    data=payload,
                    is_extended_id=False
                )

                # Transmit CAN message
                buses[ECU[can_id]].send(frame)

                # Receive CAN message
                received = receiver.recv(timeout=0.5)

                if received is None:

                    monitor.event(
                        "ERROR",
                        can_id,
                        "Virtual receiver did not receive frame"
                    )

                    continue

                # Monitor and decode message
                measurements = monitor.receive(received)

                # Save CAN messages
                log_writer.on_message_received(received)
                blf_writer.on_message_received(received)

                # Send CAN packet live to Wireshark
                if live:

                    import win32file

                    win32file.WriteFile(
                        pipe,
                        pcap_packet(received)
                    )

                sent_count += 1

                details = ", ".join(
                    f"{key}={value:.1f}"
                    for key, value in measurements.items()
                )

                print(
                    f"Frame {sent_count:02d}/{frames} "
                    f"| {ECU[can_id]:<14} "
                    f"| ID 0x{can_id:03X} "
                    f"| {details}",
                    flush=True
                )

            # Display simulation results
            print("\nFINISHED", flush=True)

            print(
                f"Frames received: {monitor.frame_count} / {frames}",
                flush=True
            )

            print(
                f"Monitor errors: {monitor.error_count}",
                flush=True
            )

            print(
                f"Saved logs: {log_directory}",
                flush=True
            )

            if live:
                print(
                    "Save the live capture using Wireshark File > Save As.",
                    flush=True
                )

            return monitor.frame_count, monitor.error_count

    except KeyboardInterrupt:
        print("\nStopped by the user.", flush=True)

    finally:
        # Close log files
        if log_writer is not None:
            log_writer.stop()

        if blf_writer is not None:
            blf_writer.stop()

        # Close virtual CAN connections
        if receiver is not None:
            receiver.shutdown()

        for bus in buses.values():
            bus.shutdown()

        # Close the Windows named pipe
        if pipe is not None:

            import pywintypes
            import win32file
            import win32pipe

            try:
                win32pipe.DisconnectNamedPipe(pipe)

            except pywintypes.error:
                pass

            win32file.CloseHandle(pipe)


# Read commands entered in Command Prompt
def main():

    parser = argparse.ArgumentParser(
        description="3-ECU live Wireshark mini-vehicle CAN prototype"
    )

    parser.add_argument(
        "--frames",
        type=int,
        default=FRAME_COUNT
    )

    parser.add_argument(
        "--no-live",
        action="store_true"
    )

    parser.add_argument(
        "--faults",
        action="store_true"
    )

    args = parser.parse_args()

    run(
        frames=args.frames,
        live=not args.no_live,
        faults=args.faults
    )


# Start the program
if __name__ == "__main__":
    main()
