# Network Traffic Analyzer

![](https://img.shields.io/badge/Python-proyecto-0e7490)

Clasifica protocolos, direcciones y volumen en capturas pcap (IPv4).

**Requisitos:** Python 3.8+

## Uso

```bash
python3 analyzer.py captura.pcap
# generar captura: sudo tcpdump -i eth0 -c 200 -w captura.pcap  (cambia eth0 por tu interfaz; "any" no se soporta)
```

Proyecto educativo. Autor: [cochesan12](https://github.com/cochesan12)
