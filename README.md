# Super Weak Password Checker

A Windows-based weak password auditing tool that supports batch multi-threaded checking. It can quickly discover weak passwords and weak credential accounts. Passwords can be checked in combination with usernames, greatly improving success rates. Supports custom service ports and dictionaries.

The tool is developed in C# and requires .NET Framework 4.8. It currently supports weak password checking for the following services:
- **SSH** - Secure Shell
- **RDP** - Remote Desktop Protocol (3389)
- **SMB** - Server Message Block
- **MySQL** - MySQL Database
- **SQLServer** - Microsoft SQL Server
- **Oracle** - Oracle Database
- **FTP** - File Transfer Protocol
- **MongoDB** - MongoDB Database
- **Memcached** - Memcached Cache Server
- **PostgreSQL** - PostgreSQL Database
- **Telnet** - Telnet Protocol
- **SMTP / SMTP_SSL** - Email Sending
- **POP3 / POP3_SSL** - Email Receiving
- **IMAP / IMAP_SSL** - Email Access
- **SVN** - Subversion
- **VNC** - Virtual Network Computing
- **Redis** - Redis Database

## Features

1. **Multi-service Support** - Supports password cracking for various common services, including RDP (3389 Remote Desktop) weak password checking.
2. **Batch Import** - Supports batch importing IP addresses or setting IP ranges, while simultaneously checking multiple services for weak passwords.
3. **Built-in Port Scanner** - The program has a built-in port scanning function, allowing checks without third-party port scanning tools.
4. **Customization** - Supports custom password dictionaries and custom ports.

## Installation

### Requirements
- Windows OS
- .NET Framework 4.8 or higher

### Download
Download the latest release and extract to a folder of your choice.

## Usage Guide

### Basic Usage

1. **Launch the application** - Run `SNETCracker.exe`

2. **Set Target**
   - Enter a single IP: `192.168.1.1`
   - Enter a domain: `example.com`
   - Enter an IP range: `192.168.1.1-192.168.1.254`
   - Or click **Import Addr** to import a list of targets from a text file

3. **Select Services**
   - Check the services you want to test from the left panel (SSH, RDP, FTP, etc.)

4. **Set Credentials**
   - **Username**: Enter a username or click **Import User** to load from file
   - **Password**: Enter a password or click **Import Pass** to load from dictionary file
   - **User Suffix**: Optional domain suffix (e.g., `@domain.com`)

5. **Configure Options**
   - **Timeout**: Connection timeout in seconds (default: 15)
   - **Thread**: Number of concurrent threads (default: 15)
   - **Retry**: Number of retry attempts (0-2)
   - **Scan Port**: Enable to verify if ports are open before testing
   - **Crack Only One Account**: Stop after finding one valid credential per target
   - **Don't Auto-Select Dictionary**: Use your custom dictionary instead of service-specific ones

6. **Start Scan**
   - Click **Start** to begin the weak password check
   - Click **Stop** to abort the scan

### Viewing Results

- Successfully cracked credentials appear in the **Weak Password List**
- Right-click on results to:
  - **Export Results** - Save to CSV file
  - **Delete Selected** - Remove selected entries
  - **Clear Results** - Clear all results
  - **Open URL** - Open target in browser
  - **Copy** - Copy credentials to clipboard

### Settings

Access **Settings** from the menu to configure:
- **Service Port Settings** - Customize default ports for each service
- **Dictionary Settings** - Edit username and password dictionaries
- **Oracle Listener Name** - Configure Oracle SID/Service names

### Tips

1. **Dictionary Files** are located in the `dic/` folder:
   - `dic_username_[service].txt` - Usernames for each service
   - `dic_password_[service].txt` - Passwords for each service

2. **Use %user% variable** in password dictionaries to try the username as password (e.g., `%user%123`)

3. **Port Scanning** is recommended when testing IP ranges to avoid timeout on closed ports

4. **Thread Count** - Higher values are faster but may trigger security controls. Start with 10-50.

## Disclaimer

⚠️ **This tool is intended for authorized security testing and auditing purposes only.**

Use this tool only on systems you own or have explicit written permission to test. Unauthorized access to computer systems is illegal. The developers are not responsible for any misuse or damage caused by this tool.

## Screenshots

![Main Interface](./sample/image.png)

---

## Credits

**Forked from:** [shack2/SNETCracker](https://github.com/shack2/SNETCracker)

**Original Author:** shack2

**Modifications:** English translation of UI and documentation
