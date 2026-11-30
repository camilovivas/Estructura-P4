#!/usr/bin/env python3
import argparse
import os
import sys
from time import sleep

sys.path.append(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utils/')
)
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from p4runtime_lib.error_utils import printGrpcError
from p4runtime_lib.switch import ShutdownAllSwitchConnections

P4INFO = "build/enrutamiento.p4.p4info.txtpb"
BMV2_JSON = "build/enrutamiento.json"

def inyectar_regla(p4info_helper, sw, ip_destino, mac_destino, puerto_salida):
    table_entry = p4info_helper.buildTableEntry(
        table_name="MyIngress.ipv4_lpm",
        match_fields={"hdr.ipv4.dstAddr": (ip_destino, 32)},
        action_name="MyIngress.ipv4_forward",
        action_params={"dstAddr": mac_destino, "port": puerto_salida})
    sw.WriteTableEntry(table_entry)

def modificar_regla(p4info_helper, sw, ip_destino, mac_destino, puerto_salida):
    # la estructura de la regla
    table_entry = p4info_helper.buildTableEntry(
        table_name="MyIngress.ipv4_lpm",
        match_fields={"hdr.ipv4.dstAddr": (ip_destino, 32)},
        action_name="MyIngress.ipv4_forward",
        action_params={"dstAddr": mac_destino, "port": puerto_salida})

    # 1. Borra la regla anterior (el switch la busca por la IP destino)
    try:
        sw.DeleteTableEntry(table_entry)
    except:
        pass # por si ya no existe

    # 2. crea la regla nueva con el puerto actualizado
    sw.WriteTableEntry(table_entry)


def leer_telemetria_s1(p4info_helper, sw):
    # 1. Obtener el ID del sensor en P4
    counter_id = p4info_helper.get_counters_id("MyIngress.sensor_puertos")
    
    # 2. Leer específicamente la telemetría del PUERTO 2 (el camino principal hacia S2)
    for response in sw.ReadCounters(counter_id, 2):
        for entity in response.entities:
            if entity.counter_entry:
                return entity.counter_entry.data.packet_count
    return 0

def main():
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(P4INFO)
    try:
        s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(name='s1', address='127.0.0.1:50051', device_id=0)
        s2 = p4runtime_lib.bmv2.Bmv2SwitchConnection(name='s2', address='127.0.0.1:50052', device_id=1)
        s3 = p4runtime_lib.bmv2.Bmv2SwitchConnection(name='s3', address='127.0.0.1:50053', device_id=2)
        s4 = p4runtime_lib.bmv2.Bmv2SwitchConnection(name='s4', address='127.0.0.1:50054', device_id=3)

        switches = [s1, s2, s3, s4]
        for sw in switches:
            sw.MasterArbitrationUpdate()
            sw.SetForwardingPipelineConfig(p4info=p4info_helper.p4info, bmv2_json_file_path=BMV2_JSON)

        print("--- INSTALANDO RUTAS BASE ---")
        # 1. Camino Principal (S2) - IDA y VUELTA
        inyectar_regla(p4info_helper, s1, "10.0.4.2", "08:00:00:00:02:00", 2)
        inyectar_regla(p4info_helper, s2, "10.0.4.2", "08:00:00:00:04:00", 2)
        inyectar_regla(p4info_helper, s4, "10.0.4.2", "08:00:00:00:04:22", 3)
        inyectar_regla(p4info_helper, s4, "10.0.1.1", "08:00:00:00:02:00", 1)
        inyectar_regla(p4info_helper, s2, "10.0.1.1", "08:00:00:00:01:00", 1)
        inyectar_regla(p4info_helper, s1, "10.0.1.1", "08:00:00:00:01:11", 1)

        # 2. Camino de Respaldo Pre-instalado (S3) - IDA y VUELTA
        inyectar_regla(p4info_helper, s3, "10.0.4.2", "08:00:00:00:04:00", 2)
        inyectar_regla(p4info_helper, s3, "10.0.1.1", "08:00:00:00:01:00", 1)
        
        print("Rutas inyectadas. Iniciando Telemetría (Sensor S1)...")
        print("-" * 40)

        # Lazo de Telemetría (Monitoreo en tiempo real por Tasa)
        ruta_actual = "S2"
        UMBRAL_PPS = 50  # Más de 50 paquetes por segundo se considera ataque 
        paquetes_anteriores = leer_telemetria_s1(p4info_helper, s1)

        while True:
            sleep(2)
            paquetes_actuales = leer_telemetria_s1(p4info_helper, s1)
            
            # Matemática de detección: (Actuales - Anteriores) / Tiempo
            pps = (paquetes_actuales - paquetes_anteriores) / 2
            paquetes_anteriores = paquetes_actuales

            print(f"[Telemetría S1] Velocidad del canal S2: {pps} paquetes/segundo")

            # Lógica de evasión basada en saturación
            if pps > UMBRAL_PPS and ruta_actual == "S2":
                print(f"\n[!] ALERTA CRÍTICA: Ataque DDoS detectado (Tasa: {pps} pps)")
                print("[!] Activando protocolo de evasión. Reconfigurando S1...")
                
                # Desvío de tráfico
                modificar_regla(p4info_helper, s1, "10.0.4.2", "08:00:00:00:03:00", 3)
                modificar_regla(p4info_helper, s4, "10.0.1.1", "08:00:00:00:03:00", 2)
                
                print("[OK] Tráfico desviado exitosamente por el camino de respaldo (S3).\n")
                ruta_actual = "S3"

    except KeyboardInterrupt:
        print("\nApagando controlador...")
    except Exception as e:
        printGrpcError(e)
    finally:
        ShutdownAllSwitchConnections()

if __name__ == '__main__':
    main()
