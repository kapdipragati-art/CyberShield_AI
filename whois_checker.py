import whois
from urllib.parse import urlparse


def get_domain_info(url):
    try:
        domain = urlparse(url).netloc

        if domain.startswith("www."):
            domain = domain.replace("www.", "")

        info = whois.whois(domain)

        return {
            "domain": domain,
            "registrar": info.registrar,
            "creation_date": str(info.creation_date),
            "expiration_date": str(info.expiration_date)
        }

    except Exception:

        return {
            "domain": "Not Found",
            "registrar": "Unknown",
            "creation_date": "-",
            "expiration_date": "-"
        }