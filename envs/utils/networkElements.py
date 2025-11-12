# -*- coding: utf-8 -*-
"""
Created on Thu Sep 26 16:25:42 2024

@author: jafernandez
"""

import random
import numpy as np
from collections import deque
import matplotlib.pyplot as plt

MIN_BENIGN = 0
MAX_BENIGN = 5
MIN_ATTACK = 2
MAX_ATTACK = 15
MEAN_ATTACK = 0.5*(MAX_ATTACK + MIN_ATTACK)
STD_ATTACK = MAX_ATTACK - MEAN_ATTACK

class Host:
    def __init__(self, is_attacked=False, attack_type=None, is_critical=False):
        self.is_attacked = is_attacked
        self.attack_type = attack_type
        self.traffic_history = deque(maxlen=100) #Historial de tráfico
        self.step_counter = 0
        self.burst_length = random.randint(1, 3)  # Duración de la ráfaga en pasos
        self.is_critical = is_critical
        #self.protocol = ['HTTP', 'ICMP', '', 'UDP']
        
        
        
    def get_traffic_rate(self):
        
        if self.is_attacked:
            if self.attack_type == 'Random':
                attack_rate = np.random.normal(MEAN_ATTACK, STD_ATTACK)
                attack_rate = np.clip(attack_rate, MIN_ATTACK, MAX_ATTACK)
            elif self.attack_type == 'Low-rate':
                # Envía tráfico solo en ráfagas cortas
                if self.step_counter < self.burst_length:
                    self.step_counter += 1
                    attack_rate = np.random.normal(MEAN_ATTACK, STD_ATTACK)
                    attack_rate = np.clip(attack_rate, MIN_ATTACK, MAX_ATTACK)
                else:
                    self.step_counter = 0  # Reset para enviar ráfagas
                    self.burst_length = random.randint(1, 3)  # Duración de la ráfaga en pasos
                    attack_rate = MIN_ATTACK
            else: attack_rate = 0
            self.traffic_history.append(attack_rate)
            return attack_rate
        else:
            base_rate = np.random.uniform(MIN_BENIGN, MAX_BENIGN)
            self.traffic_history.append(base_rate)
            return base_rate
        
        
        #return n_packets, 
    
    def update_is_attacked(self, is_attacked):
        self.is_attacked = is_attacked
    
    
    


class Router:
    def __init__(self, num_hosts):
        attack_types = ['Random']
        self.hosts = [Host(is_attacked=random.choice([True, False]), 
                           attack_type=random.choice(attack_types), 
                           is_critical=random.choice([True, False])) for _ in range(num_hosts)]
        self.filter_percentage = 1.0  # Inicialmente permite todo el tráfico
        self.num_hosts = num_hosts
        self.blocked_hosts = []  # Hosts bloqueados por el defensor
        self.monitored_traffic = deque(maxlen=5)

    def get_total_traffic(self):
        "Obtener tráfico que llega al router"
        traffic = np.zeros(self.num_hosts)
        for i, host in enumerate(self.hosts):
            if i not in self.blocked_hosts: 
                traffic[i] = host.get_traffic_rate()
            else: traffic[i] = 0
        
        total_traffic = sum(traffic)
        benign_traffic = sum(traffic[i] for i, host in enumerate(self.hosts) if host.is_attacked == False)
        malicious_traffic = total_traffic - benign_traffic
                
        self.monitored_traffic.append(total_traffic)
        
        benign_traffic_out = benign_traffic * self.filter_percentage
        malicious_traffic_out = malicious_traffic * self.filter_percentage
        
        return traffic, total_traffic * self.filter_percentage, total_traffic, benign_traffic, malicious_traffic, benign_traffic_out, malicious_traffic_out  # Aplica el filtro del router

    def set_filter(self, percentage):
        "cambiar porcentaje de filtrado de paquetes"
        self.filter_percentage = percentage
    
    def set_max_rate(self, max_rate):
        "cambiar tasa máxima que pasa el router"
        return
    
    def block_host(self, host_index):
        """Bloquea el tráfico de un host específico identificado por su índice."""
        self.blocked_hosts.append(host_index)
    
    def reset_blocked_hosts(self):
        "resetear hosts bloqueados"
        self.blocked_hosts = []
    
    def reset_monitored_traffic(self):
        self.monitored_traffic.clear()
    
    def evaluate_hosts(self):
        """Evaluar el tráfico de cada host y devolver un dict con los niveles de anomalía."""
        anomalies = {}
        for i, host in enumerate(self.hosts):
            traffic_rate = host.get_traffic_rate()
            traffic_type = host.get_traffic_type()
            anomalies[i] = anomaly_detector(traffic_rate, traffic_type)
        return anomalies
    
        

class Server:
    def __init__(self, max_rate):
        self.max_rate = max_rate
        self.current_traffic = 0

    def receive_traffic(self, traffic):
        self.current_traffic += traffic

    def is_under_attack(self):
        return self.current_traffic > self.max_rate

    def reset_traffic(self):
        self.current_traffic = 0

# Simulación del detector de anomalías con tipo de tráfico
def anomaly_detector(traffic_rate, traffic_type):
    """Simula un detector de anomalías que devuelve un valor entre 0 y 1 considerando el tipo de tráfico."""
    # Asignar factores multiplicadores
    factors = {
        'DDoS': 2.0,
        'Flooding': 1.5,
        'Low-rate': 1.2,
        'Benigno': 1.0
    }
    
    factor = factors.get(traffic_type, 1.0)  # Por defecto es 1.0 si no se reconoce el tipo
    adjusted_rate = traffic_rate * factor
    
    if adjusted_rate > 50:  # Umbral ajustable
        return min(1, adjusted_rate / 100)  # Valor entre 0 y 1
    return 0

def simulate_traffic(n_benign, n_attacked):
    """
    Función para simular tráfico en un step de n_benign host benignos y n_malign hosts atacados

    Parameters
    ----------
    n_benign : TYPE
        DESCRIPTION.
    n_attacked : TYPE
        DESCRIPTION.

    Returns
    -------
    traffic_attacked : Tráfico generado por los hosts atacantes.
    traffic_benign : tráfico generado por el hosts normales.
    traffic_total: tráfico total, suma de benign y attacked

    """
    traffic_attacked = np.sum(np.clip(np.random.normal(MEAN_ATTACK, STD_ATTACK, n_attacked), MIN_ATTACK, MAX_ATTACK))
    traffic_benign = np.sum(np.random.uniform(MIN_BENIGN, MAX_BENIGN, n_benign))
    traffic_total = traffic_attacked + traffic_benign
    return traffic_attacked, traffic_benign, traffic_total

def simulate_max_rate(num_routers, min_hosts, max_hosts, p_attacked = 0.5):
    """
    Función para simular el tráfico total generado en una red

    Parameters
    ----------
    num_routers : número de routers / subredes
    min_hosts : mínimo número de hosts en cada subred
    max_hosts : máximo número de hosts en cada subred
    p_attacked : probabilidad inicial de que un host esté atacado. The default is 0.5.

    Returns
    -------
    TYPE
        DESCRIPTION.

    """
    hosts_per_router = np.random.randint(min_hosts, max_hosts+1, size=num_routers)
    hosts_total = np.sum(hosts_per_router)
    status_hosts = np.random.choice([0, 1], p=[1 - p_attacked, p_attacked], size=hosts_total)
    n_attacked = np.sum(status_hosts)
    n_benign = hosts_total - n_attacked
    return simulate_traffic(n_benign, n_attacked)

def simulate_mean_traffic(num_routers, min_hosts, max_hosts, n_simulations=100, p_attacked=0.5):
    """
    Función que simula n_simulations veces la función simulate_max_rate

    Parameters
    ----------
    num_routers : TYPE
        DESCRIPTION.
    min_hosts : TYPE
        DESCRIPTION.
    max_hosts : TYPE
        DESCRIPTION.
    n_simulations : TYPE, optional
        DESCRIPTION. The default is 100.
    p_attacked : TYPE, optional
        DESCRIPTION. The default is 0.5.

    Returns
    -------
    traffic : TYPE
        DESCRIPTION.

    """
    traffic = np.zeros((n_simulations, 3))
    for i in range(n_simulations):
        traffic[i] = simulate_max_rate(num_routers, min_hosts, max_hosts, p_attacked)
    
    # Extraer cada columna
    attacked_traffic = traffic[:, 0]
    benign_traffic = traffic[:, 1]
    total_traffic = traffic[:, 2]
    
    plt.plot(attacked_traffic, label='Attacked Traffic')
    plt.plot(benign_traffic, label='Benign Traffic')
    plt.plot(total_traffic, label='Total Traffic', linestyle='--', color='black')
    plt.title("Traffic simulation")
    plt.xlabel("Time")
    plt.ylabel("Mb/s")
    plt.legend()
    plt.show()
    
    return traffic

def simulate_n_max_rate(max_rate_server, num_routers, min_hosts, max_hosts, n_simulations=100, p_attacked=0.5):
    """
    Función para obtener el número de veces que se supera la tasa máxima max_server_rate durante n_simulations
    ejecuciones de simulate_mean_traffic.

    Parameters
    ----------
    max_rate_server : TYPE
        DESCRIPTION.
    num_routers : TYPE
        DESCRIPTION.
    min_hosts : TYPE
        DESCRIPTION.
    max_hosts : TYPE
        DESCRIPTION.
    n_simulations : TYPE, optional
        DESCRIPTION. The default is 100.
    p_attacked : TYPE, optional
        DESCRIPTION. The default is 0.5.

    Returns
    -------
    n_max : TYPE
        DESCRIPTION.

    """
    n_max = 0 #numero de veces que se supera la tasa máxima
    traffic = simulate_mean_traffic(num_routers, min_hosts, max_hosts, n_simulations, p_attacked)
    for i in range(n_simulations):
        if traffic[i][2] > max_rate_server: n_max += 1
    return n_max
    