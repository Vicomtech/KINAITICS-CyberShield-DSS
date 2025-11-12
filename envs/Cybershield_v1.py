import gymnasium as gym
import functools

import numpy as np
from gymnasium.spaces import Discrete, Box
import random
import pandas as pd

from Network import Network




class KinaiticsEnv(gym.Env):
    
    metadata = {"render_modes": ["human", "rgb_array", "ansi"], "render_fps": 4, "name":"Entorno_Kinaitics_MTD"}
    
    def __init__(self, render_mode=None, network_topology=None):
        
        self.possible_agents = ["defensor","atacante"]
        
        # optional: a mapping between agent name and ID
        self.agent_name_mapping = dict(
            zip(self.possible_agents, list(range(len(self.possible_agents))))
        )
        
        self.n_actions = dict(defensor = 6, atacante = 4)
        
        self.max_steps = 130
        
        
        self.action_spaces = dict(defensor = Discrete(self.n_actions['defensor']), atacante = Discrete(self.n_actions['atacante']))

        self.render_mode = render_mode
        
        
        self.reset()
        
        
        self.observation_spaces = dict(defensor = Box(low=0, high=1, shape=(self.get_obs_def().size,), dtype=np.int8), 
                                       atacante = Box(low=0, high=self.network.num_nodes, shape=(self.get_obs_att().size,), dtype=np.int8))
        #self.randomize_initial_config()
        #self.network = Network(topology="swagger_server/rl_algorithms/DSS/edges.csv", nodes="swagger_server/rl_algorithms/DSS/nodes.csv")
        #self.network = Network(topology="edges.csv", nodes="nodes.csv")
        
        self.token = "random_str"
        self.defensor = "random"
        self.attack_id = "attack_id"
        
        # optional: we can define the observation and action spaces here as attributes to be used in their corresponding methods
        """
        self._action_spaces = {agent: Discrete(3) for agent in self.possible_agents}
        self._observation_spaces = {
            agent: Discrete(4) for agent in self.possible_agents
        }
        
        
        """
        self.actions_def = {
            0: "ISOLATE",
            1: "HONEYNET",
            2: "CHECK",
            3: "REBOOT",
            4: "UPGRADE",
            5: "MOVE FLAG",
        }
        
       
    def randomize_initial_config(self):
        column_names = ['Type', 'NVD', 'Flag', 'Migration', 'Subnet', 'Link', 'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A', 'IS', 'ES', 'BS', 'Scope', 'Upgrade', 'Honeynet']
        
        df = pd.read_csv('nodes.csv', delimiter=';')
        #df = pd.read_csv('nodes.csv', delimiter=';')

        srv_nodes = random.sample(range(4, 12), 4)
        srv_nodes = sorted(srv_nodes[:4])
        srv_flags = random.sample(srv_nodes, 2)

        df['Type'] = 0
        df['Flag'] = 0
        df['Migration'] = 0
        for i, node in enumerate(srv_nodes):
            df.iloc[node, 0] = 1
            df.iloc[node, 8] = 1
            df.iloc[node, 3] = i + 1
        for flag in srv_flags:
            df.iloc[flag, 2] = 1



        #df.to_csv('swagger_server/rl_algorithms/DSS/nodes.csv', sep=';', index=False)
        df.to_csv('nodes.csv', sep=';', index=False)



    def render():
        
        pass
    
    def get_obs_def(self):
        
        for i in range(len(np.unique(self.network.subnet))-1):
            attacked = self.network.state == 1
            honeynet = self.network.honeynets == 1
            isolated = self.network.isolated == 1
            subnet = self.network.subnet == i
            flags = self.network.flag == 1
            
            self.obs_def[0, i] = len(np.where(attacked & subnet)[0]) #nodos atacados por subnet
            self.obs_def[1, i] = len(np.where(honeynet & subnet)[0]) #nodos enviados a honeynet por subnet
            self.obs_def[2, i] = len(np.where(isolated & subnet)[0]) #nodos aislados por subnet
            self.obs_def[3, i] = len(np.where(~attacked & ~honeynet & ~isolated & subnet)[0]) #nodos sin atacar por subnet
            self.obs_def[4, i] = len(np.where(flags & subnet)[0]) #nodos con flags en cada subnet
            
            
        
        return self.obs_def
    
    def get_obs_att(self):
        
        obs = np.append(self.network.attacked.sum(), self.network.scanned.sum())
        
        return obs
    
    def reset(self, seed=None, options=None):
        # We need the following line to seed self.np_random
        super().reset(seed=seed)
        
        self.step_counter = 0
        
        
        
        self.counter_def = np.zeros(self.n_actions['defensor'])
        self.counter_att = np.zeros(self.n_actions['atacante'])
        

        #self.randomize_initial_config()
        #self.network = Network(topology="swagger_server/rl_algorithms/DSS/edges.csv", nodes="swagger_server/rl_algorithms/DSS/nodes.csv")
        self.network = Network(topology="edges.csv", nodes="nodes.csv")

        #self.nodes_state = np.zeros(self.num_nodes)
        #self.links = np.ones(self.num_links)
        
        self.obs_def = np.zeros((5, len(np.unique(self.network.subnet))-1))
        obs_def = self.get_obs_def().flatten()
        obs_att = self.get_obs_att()
        observation = dict(defensor = obs_def, atacante = obs_att)
        info = dict(defensor = "none", atacante = "none")
        

        return observation, info
    
    
    def step(self, agent=None, action_def=None, action_att=None, node_att=None, random_choice_att=True):
        
        """
        if agent is None:
            raise ValueError('The value of agent cannot be None.')
        if agent != 'attacker' or 'defender':
            raise SyntaxError('agent must be either "attacker" or "defender"')
        """
        self.counter_def[action_def] += 1
        self.counter_att[action_att] += 1
        
        self.step_counter += 1
        
        info = dict(defensor = "none", atacante = "none")
        
        terminated = False
        truncated = False
        
        """
        if agent=='attacker':
        """

        #action_att = body['action'] #int.  -1=nothing 0=scan 1=brute_force 2=exfil 3-mitm 4-removablemedia 5-db_inyection 6-priv_escalation 7-backdoor 
        if action_att == 7:
            """
            No action
            """
            #self.counter_pass_attacker += 1
            reward_att = 0
            
        elif action_att == 0:
            """
            Scan node
            """
            #self.counter_scan += 1
            if random_choice_att: 
                success_att = self.network.scan(random_choice=True)
            else:
                success_att = self.network.scan(node=node_att, random_choice=False)
            
            reward_att = 0
            if success_att: reward_att = 0.5

        elif action_att == 1:
            """
            Brute force access attack
            """
            #self.counter_exploit += 1
            if random_choice_att: reward_att, victoria, success_att = self.network.exploit_lateral_mov(random_choice=True)
            else: reward_att, victoria, success_att = self.network.exploit_lateral_mov(node=node_att, random_choice=False)
            
            if victoria: 
                #ATACANTE GANA LLEGANDO A UN FLAG
                terminated = True
                info = dict(defensor = "DERROTA", atacante = "VICTORIA")
                observation = dict(defensor = self.get_obs_def().flatten(), atacante = self.get_obs_att())
                reward = dict(defensor = -10, atacante = 10)
                return observation, reward, terminated, truncated, info
            
        elif action_att == 2: #or action_att == 4 or action_att == 5: 
            """
            Data exfiltration attack
            """
            #self.counter_exploit += 1
            if random_choice_att: reward_att, victoria, success_att = self.network.exploit_data(random_choice=True)
            else: reward_att, victoria, success_att = self.network.exploit_data(node=node_att, random_choice=False)
            
            if victoria: 
                #ATACANTE GANA LLEGANDO A UN FLAG
                terminated = True
                info = dict(defensor = "DERROTA", atacante = "VICTORIA")
                observation = dict(defensor = self.get_obs_def().flatten(), atacante = self.get_obs_att())
                reward = dict(defensor = -reward_att, atacante = reward_att)
                return observation, reward, terminated, truncated, info
            pass
        
        elif action_att == 3: #idea: simkillchain boost vp
            """
            Priv escalation attack
            """
            #self.counter_pass_attacker += 1 
            if random_choice_att: reward_att, success_att = self.network.exploit_privilege_esc(random_choice=True)
            else: reward_att, success_att = self.network.exploit_privilege_esc(node=node_att, random_choice=False)
 

 
        elif action_att == 4: #not impl
            """
            Set a backdoor for access
            """
            #self.counter_pass_attacker += 1
            reward_att = 0
        
        elif action_att == 5: #not impl
            """
            Removable media phisical attack
            """
            #self.counter_exploit += 1
            if random_choice_att: reward_att, victoria = self.network.exploit_access(random_choice=True)
            else: reward_att, victoria = self.network.exploit_access(node=node_att, random_choice=False)
            
            if victoria: 
                #ATACANTE GANA LLEGANDO A UN FLAG
                terminated = True
                info = dict(defensor = "DERROTA", atacante = "VICTORIA")
                observation = dict(defensor = self.get_obs_def().flatten(), atacante = self.get_obs_att())
                reward = dict(defensor = -10, atacante = 10)
                return observation, reward, terminated, truncated, info
        
        else: raise ValueError('Action for the attacker not valid')
                
        """
        if agent=='defender':
        """
        
        # self.network.check()
            
        if action_def == 0:
            """
            Isolate node. eliminate links with other nodes
            """
            #self.counter_isolate += 1
            
            success, node = self.network.isolate(random_choice=True)
            
            if success: 
                self.obs_def[1, self.network.subnet[node]] += 1
                self.obs_def[0, self.network.subnet[node]] -= 1
                self.obs_def[3, self.network.subnet[node]] -= 1
            
            
            """
            if self.network.attacked[:(self.network.num_nodes-self.network.honeynet_size)].sum() == 0: 
                #DEFENSOR GANA. TODOS LOS NODOS AISLADOS
                terminated = True
                info = dict(defensor = "VICTORIA", atacante = "DERROTA")
                observation = dict(defensor = self.get_obs_def(), atacante = self.get_obs_att())
                reward = dict(defensor = 10, atacante = -10)
                return observation, reward, terminated, truncated, info
            """
                
            reward_def = 0
        
        elif action_def == 1:
            """
            honeynet
            """
            #self.counter_check += 1
            reward_def = 0
            success, node = self.network.honeynet(random_choice=True)
            
            if success: 
                self.obs_def[2, self.network.subnet[node]] += 1
                self.obs_def[0, self.network.subnet[node]] -= 1
                self.obs_def[3, self.network.subnet[node]] -= 1
        
            
        elif action_def == 2:
            """
            Check node status
            """
            #self.counter_check += 1
            reward_def = -1
            success, node = self.network.check(random_choice=True, random_subnet=True)
            
            if success: self.obs_def[0, self.network.subnet[node]] += 1
            
            #result = self.network.check(random_choice=True)
           # if not result: reward_def = -1
        
        elif action_def == 3:
            """
            Reboot node
            """
            #self.counter_check += 1
            reward_def = 0
            success, node = self.network.reboot(random_choice=True)
            
            if success: 
                self.obs_def[0, self.network.subnet[node]] -= 1
                self.obs_def[3, self.network.subnet[node]] += 1
        
        elif action_def == 4:
            """
            upgrade
            """
            #self.counter_check += 1
            reward_def = 0
            self.network.upgrade(random_choice=True)
            success = True

        elif action_def == 5:
            """
            Move flag to another possible node
            """
            #self.counter_moveflag += 1
            
            success, derrota = self.network.move_flag(random_choice=True)
            reward_def = 0
            
            if derrota:
                #DEFENSOR PIERDE. ATACANTE ESTÁ EN FLAG
                terminated = True
                info = dict(defensor = "DERROTA", atacante = "VICTORIA")
                observation = dict(defensor = self.get_obs_def().flatten(), atacante = self.get_obs_att())
                reward = dict(defensor = -10, atacante = 10)
                return observation, reward, terminated, truncated, info

        elif action_def == 6:
            """
            Reconnect node to the main network
            """
            #self.counter_reconnect += 1
            
            self.network.reconnect(random_choice=True)
            reward_def = 1
        
        elif action_def == 7:
            """
            No action
            """               
            #self.counter_pass_defender += 1
            reward_def = 0
            
        
        else: raise ValueError('Action for the defender not valid')
            
        if self.step_counter == self.max_steps: truncated=True
        observation = dict(defensor = self.obs_def.flatten(), atacante = self.get_obs_att())
        
        terminated, reward, info_ = self.get_terminated_def()
        
        if not(terminated):
            reward = dict(defensor = reward_def, atacante = reward_att)
            info = dict(defensor = [float(action_def), success], atacante=[float(action_att), success_att])
        else:
            info = info_
       
        return observation, reward, terminated, truncated, info
        
    
    def get_impossible_actions_def(self):
        
        actions_impossible = np.array([], dtype=int)
        #move flag, check and no action are always possible
        
        c1 = self.network.state == 1
        c2 = self.network.honeynets == 0
        c3 = self.network.isolated == 0
        c4 = self.network.node_links == 0
        c5 = self.network.migration == 0
        
        if not np.any(c1 & c2 & c3 & c4 & c5): actions_impossible = np.append(actions_impossible, [0,1]) #isolate and honeynet are not availables
        if not np.any(c1 & c2 & c3): actions_impossible = np.append(actions_impossible, 3) #reboot node is not available
        #if self.network.isolated.sum() == 0:  actions_impossible = np.append(actions_impossible, 1) #reconnect node is not available
        if self.network.upgrades.sum() == 0: actions_impossible = np.append(actions_impossible, 4) #Upgrade is not available
        return actions_impossible
    
    
    def get_impossible_actions_att(self):
        
        actions_impossible = np.array([], dtype=int) 
        #scan and no action are always possible
        
        if np.any(self.network.get_possible_scan_node() == 1) == False: actions_impossible = np.append(actions_impossible, 0) #scan node is not available
        if np.any(self.network.get_possible_exploit_node() == 1) == False: actions_impossible = np.append(actions_impossible, 1) #exploit node is not available
        if np.any(self.network.get_possible_exfil_node() == 1) == False: actions_impossible = np.append(actions_impossible, 2) #exfil node is not available
        if np.any(self.network.get_possible_priv_escalation() == 1) == False: actions_impossible = np.append(actions_impossible, 3) #privilege scalation is not available
        
        return actions_impossible
    

    def get_terminated_def(self):
        
        terminated = False
        reward = 0
        info = 0
        
        c1 = self.network.attacked == 1
        c2 = self.network.honeynets == 0
        c3 = self.network.isolated == 0
        
        if np.any(c1 & c2 & c3) == False: 
            #DEFENSOR GANA. TODOS LOS NODOS AISLADOS
            terminated = True
            info = dict(defensor = "VICTORIA", atacante = "DERROTA")
            reward = dict(defensor = 10, atacante = -10)
        
        return terminated, reward, info
    

    def count_vp(self):
        for idx, val in enumerate(self.network.vp_gen_round):
            if val > 0:
                self.network.vp += val * self.network.impact_score[idx]


