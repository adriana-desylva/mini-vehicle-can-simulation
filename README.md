# Mini-Vehicle CAN Network Simulation
## Project Overview
The mini-vehicle CAN network simulation is a Windows-based design developed to demonstrate automotive Controller Area Network (CAN) communication without requiring physical CAN hardware. The project uses Python and virtual CAN bus to simulate communication between multiple electronic control units. CAN messages are transmitted, received, decoded, and monitored to evaluate network operation and detect communication faults.
## Technologies Used
* Python
* Python-CAN
* Virtual CAN bus
* Wireshark
* Windows
* GitHub
## Simulated Electronic Control Units
The simulation consists of three electronic control units connected through a shared virtual CAN network. Each ECU is responsible for transmitting measurements associated with a particular vehicle susystem.
| ECU | CAN ID | Transmitted Information |
| --- | ------ | ----------------------  |
| Powertrain ECU | 0x100 | Engine RPM and coolant temperature |
| Powertrain ECU | 0x110 | Throttle position |
| Chassis ECU | 0x200 | Vehicle speed and brake position |
| Electrical ECU | 0x300 | Battery voltage and ignition status |

A centralized monitoring node receives and validates messages transmitted by all three ECUs.
## System Features
### Virtual CAN Communication
Three simulated ECUs transmit CAN messages through a shared virtual CAN bus. Each ECU is assigned specific message identifiers and transmission intervals to represent periodic communication within an automotive network.
### Signal Encoding and Decoding
Simulated vehicle measurements are converted into eight-byte CAN message payloads using predefined scaling factors and offsets. The receiving monitor reconstructs the original measurements from the encoded data.
### Message Scheduling 
Each CAN message is transmitted according to its configured transmission period. The scheduling mechanism allows multiple ECUs to communicate through the same virtual network while maintaining independent transmission intervals.
### Rolling Counter Validation
A four-bit rolling counter is included in selected CAN messages. The counter increments with each transmission and wraps from 15 back to 0. The receiving monitor checks the counter sequence to identify unexpected counter values.
### Checksum Validation 
An application-level checksum is calculated using the CAN identifier and the first seven bytes of the message payload. The receiving monitor recalculates the checksum to identify corrupted messages.
### Fault Injection and Detection
A dedicated fault-injection mode intentionally introduces communication errors into the simulated network. The monitoring system detects abnormal conditions and records diagnostic events without requiring physical faults or hardware modifications.
### Wireshark Integration
CAN frames are converted into a Wireshark-compatible packet format and can be transmitted through a Windows named pipe for live visualization. Users can inspect CAN identifiers, payload bytes, timestamps, and network traffic patterns.
### Data Logging
Network messages and diagnostic events are saved to external files, allowing simulation results to be reviewed after the application has finished executing.
## Simulated Driving Scenario
The simulation follows a sequence of vehicle operating conditions:
1. Acceleration
2. Cruising
3. Braking
4. Idle

The simulated signals change throughout operating conditions to represent vehicle behaviour.
## System Architecture
The application is organized around a virtual CAN network connecting three simulated transmitting ECUs and a centralized receiving monitor.

The driving scenario generates vehicle measurements, which are encoded into CAN message payloads. Each ECU transmits its assigned messages through the virtual CAN bus. The monitoring node receives the messages, decodes their contents, and performs validation checks.

Network traffic is forwarded to Wireshark for visualization and recorded in external log files. Detected communication faults are recorded separately in a diagnostic event log.
## System Data Flow 
1. Generate simulated vehicle measurements.
2. Schedule ECU message transmissions.
3. Encode measurements into eight-byte CAN payloads.
4. Apply rolling counters and checksums where required.
5. Introduce intentional faults when fault mode is enabled.
6. Transmit messages through the virtual CAN network.
7. Receive and decode CAN messages.
8. Validate message timing, integrity, and signal ranges.
9. Display decoded measurements in the terminal.
10. Forward CAN traffic to Wireshark and save log files.

## Installation and Setup
### Prerequisites
* Windows operating system
* Python 3
* Wireshark
* Python-CAN library
* PyWin32 library

### Installation Dependencies
Open Command Prompt and execute:

py -m pip install python-can pywin32

Download or clone the repository and navigate to the directory containing the Python source file.

Ensure that Wireshark is installed. If Wireshark is installed in a non-default location, update the executable path within the Python script.

## Running the Simulation
### Normal Operating Mode
Execute the following command to run the standard simulation with live Wireshark visualization:

py mini_vehicle_v2.py
### Fault Injection Mode
Execute the following command to introduce intentional communication faults:

py mini_vehicle_v2.py --faults
### Custom Frame Count
The default simulation transmits 60 successfully received frames. The number of frames can be adjusted using the following command:

py mini_vehicle_v2.py --frames 120
