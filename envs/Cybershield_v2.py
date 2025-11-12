# -*- coding: utf-8 -*-
"""
Created on Thu Sep 26 16:26:31 2024

@author: jafernandez
"""

import gymnasium as gym
import numpy as np
import random
import matplotlib.pyplot as plt
import networkx as nx
from gymnasium.spaces import Discrete, Box
from gymnasium import spaces

from environments.envs.utils.networkElements import Server, Router
from environments.envs.utils.select_actions import split_action_idx

#POSIBILIDADES_ROUTER = 5 #Número de posibles estados (% de filtrado) de un router
#MIN_FILTER = 0.1 #% mínimo que deja pasar cada router
#MIN_HOSTS = 2 #Mínimo de hosts por router
#MAX_HOSTS = 4 #Máximo de hosts por router

class ServerDoS(gym.Env):
    def __init__(self, max_server_rate=60, num_routers=3, min_hosts=2, max_hosts=6, min_filter=0.1, posibilidades_router=5, gamma_reward=0.9, block=False, max_steps_per_episode=50, joint_reward = True):
        
        metadata = {"render_modes": ["human", "rgb_array"], "render_fps": 4}
        
        #ENTRADAS
        self.min_hosts = min_hosts
        self.max_hosts = max_hosts
        self.min_filter = min_filter
        self.posibilidades_router = posibilidades_router
        self.num_routers = num_routers
        self.max_server_rate = max_server_rate
        self.block_list = block #activar bloqueo de hosts específicos
        self.gamma_reward = gamma_reward #hiperparámetro para la función de recompensa
        self.joint_reward = joint_reward
        
        #INSTANCIAR SERVER Y ROUTERS
        self.server = Server(max_server_rate)
        self.hosts_per_router = np.random.randint(self.min_hosts, self.max_hosts+1, size=self.num_routers)
        self.routers = [Router(self.hosts_per_router[i]) for i in range(num_routers)]
        
        self.action_costs = {
        'block_host': 5,
        'set_filter': 2,
        'monitor_traffic': 1,
        'classify_traffic': 3
        }
        self.max_steps = max_steps_per_episode #max steps en cada juego
        
        self.benign_traffic_in = np.zeros(self.num_routers)
        self.benign_traffic_out = np.zeros(self.num_routers)
        
        self.malicious_traffic_in = np.zeros(self.num_routers)
        self.malicious_traffic_out = np.zeros(self.num_routers)
        
        self.n_actions = dict(defensor_centralized = self.posibilidades_router ** self.num_routers, defensor_independent = self.posibilidades_router, atacante = 4)
        self.obs_def = np.zeros((4,self.num_routers))
        
        
        
        self.agents = []
        
        for i in range(num_routers):
            self.agents.append('Router_' + str(i))
        
        self.reset()
        
        #low_def_centralized = np.array(num_routers * [self.min_hosts] + num_routers * 4 * [0])
        #low_def_independent = np.array((self.min_hosts, 0, 0, 0, 0))
        #high_def_centralized = np.array(num_routers * [self.max_hosts] + num_routers * 2 * [max_server_rate] + num_routers * [1] + num_routers * [self.max_hosts])
        #high_def_independent = np.array((self.max_hosts, max_server_rate, max_server_rate, 1, self.max_hosts))
        
        low_def_centralized = np.array(num_routers * [self.min_hosts] + num_routers * 3 * [0])
        low_def_independent = np.array((self.min_hosts, 0, 0, 0))
        high_def_centralized = np.array(num_routers * [self.max_hosts] + num_routers * 2 * [max_server_rate] + num_routers * [1])
        high_def_independent = np.array((self.max_hosts, max_server_rate, max_server_rate, 1))
        
        self.observation_spaces = spaces.Dict(
            {
                "defensor_centralized": Box(low=low_def_centralized, high=high_def_centralized, shape=(self.get_obs_def().size,), dtype=np.float16), 
                "atacante": Box(low=0, high=1, shape=(self.obs_att.size,), dtype=np.float16),
                "defensor_independent": Box(low=low_def_independent, high=high_def_independent, shape=(int(self.get_obs_def().size/self.num_routers),), dtype=np.float16)
             }
                                       )
        
        self.action_spaces = spaces.Dict(
            {
                "defensor_centralized": Discrete(self.n_actions["defensor_centralized"]), 
                "atacante": Discrete(self.n_actions["atacante"]),
                "defensor_independent": Discrete(self.n_actions["defensor_independent"])
             }
                                       )
        for agent in self.agents:
            self.action_spaces[agent] = Discrete(self.n_actions["defensor_independent"]) 
            self.observation_spaces[agent] = Box(low=low_def_independent, high=high_def_independent, shape=(int(self.get_obs_def().size/self.num_routers),), dtype=np.float16)

        
    def reset(self, seed=None):
        super().reset(seed=seed)
        
        self.server.reset_traffic()
        
        #self.counter_def = np.zeros(self.n_actions['defensor_centralized'])
        #self.counter_att = np.zeros(self.n_actions['atacante'])
        """
        for i in range(len(self.routers)):
            self.routers[i].reset_blocked_hosts()
            self.routers[i].reset_monitored_traffic()
        """
        self.steps_counter = 0
        self.hosts_per_router = np.random.randint(self.min_hosts, self.max_hosts+1, size=self.num_routers)
        self.routers = [Router(self.hosts_per_router[i]) for i in range(self.num_routers)]
        
        self.hosts_attacked = np.zeros(self.num_routers)
        
        for i in range(self.num_routers):
            for j in range(self.hosts_per_router[i]):
                if self.routers[i].hosts[j].is_attacked:
                    self.hosts_attacked[i] += 1
        
        #self.obs_def[4] = self.hosts_attacked 
        
        actions = split_action_idx(random.randint(0, self.n_actions["defensor_centralized"]), self.posibilidades_router * np.ones(self.num_routers))
        actions = actions * (1-self.min_filter) / (self.posibilidades_router - 1) + self.min_filter
        
        # Acciones: porcentajes de filtrado para cada router
        for i, action in enumerate(actions):
            self.routers[i].set_filter(action)
        
        self.obs_att = np.zeros(3)
        #obs_def = self.get_obs_def().flatten()
        obs_att = self.get_obs_att()
        
        #observation = dict(defensor = self.get_obs_def().flatten(), atacante = obs_att)
        
        observation = {agent: self.get_obs_def()[:,i] for i, agent in enumerate(self.agents)}
        
        info = dict(defensor = "none", atacante = "none")
        
        return observation, info
    
    def step(self, action_def, action_att = None):
        """
        

        Parameters
        ----------
        action_def : TYPE
            DESCRIPTION.
        action_att : TYPE, optional
            DESCRIPTION. The default is None.

        Returns
        -------
        observation : TYPE
            DESCRIPTION.
        reward : TYPE
            DESCRIPTION.
        terminated : TYPE
            DESCRIPTION.
        truncated : TYPE
            DESCRIPTION.
        info : TYPE
            DESCRIPTION.

        """
        self.steps_counter += 1
        
        self.step_def(action_def)
        
        #POR AQUÍ HABRÍA QUE METER LA ACCIÓN DEL ATACANTE.
        #DE MOMENTO EL TRÁFICO MALIGNO ES ALEATORIO
        
        
        self.get_obs_def()
        # Estado de ataque
        self.server.reset_traffic()
        self.server.receive_traffic(self.total_traffic)

        terminated_ = self.server.is_under_attack()
        truncated_ = False
        if self.steps_counter >= self.max_steps: truncated_ = True
        
        #observation = dict(defensor = self.obs_def.flatten(), atacante = self.get_obs_att())
        #reward = dict(defensor = self.get_reward_def(), atacante = self.get_reward_att())
        
        terminated = {agent: terminated_ for agent in self.agents}
        truncated = {agent: truncated_ for agent in self.agents}
        observation = {agent: self.obs_def[:,i] for i, agent in enumerate(self.agents)}
        
        rew = self.get_reward_def()
        
        if self.joint_reward:
            reward = {agent: rew[-1] for agent in self.agents}
        else:
            reward = {agent: rew[i] for i, agent in enumerate(self.agents)}
        
        #reward["general"] = rew[-1]
        
        action_def_ = np.array(list(action_def.values()))
        
        if not(terminated_):
            #info = dict(defensor = self.get_actions(action_def), atacante=action_att)
            info = {agent: action_def_[i] for i, agent in enumerate(self.agents)}
        else:
            #info = dict(defensor = "DERROTA", atacante = ["VICTORIA", self.server.current_traffic])
            info = {agent: "DERROTA" for agent in self.agents}
        
        if truncated_: info = dict(defensor = "VICTORIA", atacante = "DERROTA")
        
        
        
        
        return observation, reward, terminated, truncated, info
    
    def step_def(self, action_def):
        
        #self.counter_def[action_def] += 1
        
        # Bloquear hosts específicos
        if self.block_list:
            for router_index, host_index in self.block_list:
                self.routers[router_index].block_host(host_index)
        
        #if centralized: action_def = split_action_idx(action_def, self.posibilidades_router * np.ones(self.num_routers))
        actions = self.get_actions(action_def)
        
        # Acciones: porcentajes de filtrado para cada router
        for i, action in enumerate(actions):
            self.routers[i].set_filter(action)


        for i, router in enumerate(self.routers):
            router.set_filter(actions[i])
        
    
    def get_obs_def(self):
        """
        Función para obtener la observación del defensor. En este caso, consiste en
        una matriz, donde cada columna representa a cada router y las filas son:
            0. número de hosts conectados a ese router
            1. rate que LLEGA al router
            2. rate medio de los últimos 5 steps que LLEGA al router
            3. % filtrado de ese router
            4. (Hosts atacados)
            5. (Diferencia entre tasa máxima y tasa que llega?)
            

        Returns
        -------
        Observación del defensor

        """
        self.total_traffic = 0
        
            
        for i in range(self.num_routers):
            self.obs_def[0,i] = int(self.hosts_per_router[i]) #número de hosts en ese router
            _, router_traffic_out, self.obs_def[1,i], self.benign_traffic_in[i], self.malicious_traffic_in[i], self.benign_traffic_out[i], self.malicious_traffic_out[i] = self.routers[i].get_total_traffic() #rate que LLEGA al router
            self.obs_def[3,i] = self.routers[i].filter_percentage
            self.obs_def[2,i] = np.mean(self.routers[i].monitored_traffic)
            self.total_traffic += router_traffic_out
        
        
            
        return self.obs_def
    
    def get_obs_att(self):
        
        self.obs_att = np.zeros(3)
        
        return self.obs_att
        
        
    def get_actions(self, actions):
        """
        Función para obtener el filtrado de cada router, en función de las acciones que reciba como entrada.
        Por ejemplo:
            actions = [0,4,3]
            POSIBILIDADES_ROUTER = 5
            MIN_FILTER = 0.1
            
            La salida sería: [0.1, 1, 0.775]

        Parameters
        ----------
        actions : TYPE
            DESCRIPTION.

        Returns
        -------
        TYPE
            DESCRIPTION.

        """
        
        actions = np.array(list(actions.values()))
        
        return actions * (1-self.min_filter) / (self.posibilidades_router - 1) + self.min_filter
    
    def get_inverse_actions(self,actions):
        
        gap = (1-self.min_filter) / (self.posibilidades_router - 1)
        ac = (actions - self.min_filter)/gap
        
        return np.array(ac, dtype=int)
        
    
    def get_reward_def(self):
        """
        Función para obtener la recompensa. Dependerá de:
            - Que la tasa que llega al servidor sea menor que la máxima
            - Castigar que se filtre tráfico benigno --> QoS

        Returns
        -------
        reward : array con el reward por router y en el último elemento la recompensa media.

        """
        
        reward = np.zeros(self.num_routers+1) 
        
        if self.server.is_under_attack(): return -1*np.ones(self.num_routers+1)
        
        p_benign_total = 0
        p_malicious_total = 0
        if np.sum(self.benign_traffic_in) > 0: p_benign_total = np.sum(self.benign_traffic_out) / np.sum(self.benign_traffic_in)
        if np.sum(self.malicious_traffic_in) > 0: p_malicious_total = np.sum(self.malicious_traffic_out) / np.sum(self.malicious_traffic_in)
        reward[-1] = self.gamma_reward * p_benign_total + (1 - self.gamma_reward) * (1 - p_malicious_total)
        
        #if sum(self.benign_traffic_in) > 0: reward = sum(self.benign_traffic_out) / sum(self.benign_traffic_in)
        for i in range(self.num_routers):
            p_benign = 0
            p_malicious = 0
            
            if self.benign_traffic_in[i] > 0: p_benign = self.benign_traffic_out[i] / self.benign_traffic_in[i]
            if self.malicious_traffic_in[i] > 0: p_malicious = self.malicious_traffic_out[i] / self.malicious_traffic_in[i]
            reward[i] = self.gamma_reward * p_benign + (1 - self.gamma_reward) * (1 - p_malicious)
        
        return reward
    
    def get_reward_att(self):
        
        return 0
    
    def get_impossible_actions_def(self):
        
        return []
    
    def get_impossible_actions_att(self):
        
        return []
    
    def state(self):
        
        state = np.array(self.obs_def.flatten(), dtype=np.float32)
        
        return state
    
    def action_space(self, agent):
        
        return self.action_spaces[agent]
    
    def observation_space(self, agent):
        
        return self.observation_spaces[agent]
        
        
    def render(self):
        G = nx.DiGraph()
        node_colors = []  # Lista para almacenar los colores de los nodos
        
        # Añadir routers como nodos
        for router_id, router in enumerate(self.routers):
            G.add_node(f"Router {router_id}")
            node_colors.append("green")  # Color para los routers
            
            # Añadir hosts como nodos conectados a los routers
            for host_id, host in enumerate(router.hosts):
                G.add_node(f"Host {host_id} (R{router_id})")
                G.add_edge(f"Host {host_id} (R{router_id})", f"Router {router_id}")
                
                # Color del host basado en si está atacado o no
                if host.is_attacked:  # Supongo que hay un campo 'is_attacked' en cada host
                    node_colors.append("red")  # Hosts atacados en rojo
                else:
                    node_colors.append("blue")  # Hosts no atacados en azul
                
        #for server_id in range(len(self.server)):
        #    G.add_node(f"Server {server_id}")
        #    for router_id in range(len(self.routers)):
        #        G.add_edge(f"Router {router_id}", f"Server {server_id}")
        
        G.add_node("Server")
        node_colors.append("orange")  # Color para los servidores
        for router_id in range(len(self.routers)):
            G.add_edge(f"Router {router_id}", "Server")
        
        pos = nx.spring_layout(G)  # Layout para hacer el gráfico más legible
        
        pos["Server"] = (0,(len(self.routers)+1)/2)
        
        for i in range(len(self.routers)):
            pos[f"Router {i}"] = (1, 2*i)
        
        for router_id, router in enumerate(self.routers):
            for host_id, host in enumerate(router.hosts):
                pos[f"Host {host_id} (R{router_id})"] = (2, 2*router_id + host_id * 0.6)
        
        nx.draw(G, pos, with_labels=True, node_color=node_colors, node_size=800, font_size=10, font_weight="bold")
        plt.show()