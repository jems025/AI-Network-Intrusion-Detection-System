
import ipaddress

def detect_ip(ip):
    try:
        address = ipaddress.ip_address(ip)

        if address.is_private:
            return "Private IP"
        else:
            return "Public IP"

    except ValueError:
        return "Invalid IP Address"


ip = input("Enter IP Address: ")
print(detect_ip(ip))
