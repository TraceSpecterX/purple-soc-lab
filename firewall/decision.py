"""Motor de decisión del firewall, separado de NFQUEUE para poder probarlo sin red.

Una regla de reglas.json puede definir cualquiera de estos campos. Todos los que
aparezcan en la regla deben coincidir con el paquete (Y lógico). Los que no aparecen
no se comprueban, así que las reglas antiguas que solo tienen "origen" siguen igual.

    origen          IP de origen literal          (ej. "10.50.0.30")
    destino         IP de destino literal         (ej. "10.50.0.30")
    protocolo       "tcp", "udp" o "icmp"
    puerto_destino  puerto de destino (entero)    (solo tcp y udp)

La primera regla que coincide manda. Si ninguna coincide, se aplica la política por defecto.
"""

CAMPOS = ("origen", "destino", "protocolo", "puerto_destino")


def coincide(regla, paquete):
    """True si todos los campos definidos en la regla coinciden con el paquete."""
    return all(paquete.get(campo) == regla[campo] for campo in CAMPOS if campo in regla)


def decidir(paquete, config):
    """Devuelve "bloquear" o "aceptar" para el paquete según la configuración."""
    for regla in config["reglas"]:
        if coincide(regla, paquete):
            return regla["accion"]
    return config["politica_por_defecto"]
