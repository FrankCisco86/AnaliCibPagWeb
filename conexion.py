import ssl
import socket


def conectar_sitio(dominio, puerto=443, timeout=10):
    """
    Establece una conexion SSL con el dominio dado.
    Devuelve el certificado en formato DER y la version de TLS usada.
    Si falla (sin HTTPS, expirado, sin conexion), devuelve (None, None).
    """
    contexto = ssl.create_default_context()

    try:
        with socket.create_connection((dominio, puerto), timeout=timeout) as sock:
            with contexto.wrap_socket(sock, server_hostname=dominio) as ssock:
                version_tls = ssock.version()                    # ej. 'TLSv1.3'
                cert_der    = ssock.getpeercert(binary_form=True) # certificado raw
                return cert_der, version_tls

    except ssl.SSLCertVerificationError:
        # Certificado invalido, expirado o no confiable
        return None, None

    except ssl.SSLError:
        # Error general de SSL
        return None, None

    except socket.timeout:
        # El sitio no respondio a tiempo
        return None, None

    except ConnectionRefusedError:
        # Puerto 443 cerrado
        return None, None

    except OSError:
        # Dominio no encontrado u otro error de red
        return None, None
