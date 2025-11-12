# -*- coding: utf-8 -*-
"""
Created on Wed Jan 31 16:30:22 2024

@author: jafernandez
"""

#from Node import Node
import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt
import numpy as np
import random

MAX_VIC_POINTS = 800
PROB_CHECK_AUTO = 0.05

class Network():
    
    def __init__(self, subnets=4, topology=None, nodes=None):
        
        self.reward_lateral_mov = 2
        self.reward_exfil = 1.5
        self.reward_priv_escalation = 0.5
        
        self.max_nodes_attacked = np.ceil(0.4 * 16)
        
        self.edges = pd.read_csv(topology, sep=';')
        self.G = nx.from_pandas_edgelist(self.edges, self.edges.columns[0], self.edges.columns[1])
        #nx.draw(G, with_labels=True, font_weight='bold')
        #plt.show()
        
        self.num_links = len(self.G.edges)
        self.num_nodes = len(self.G.nodes)

        self.nodes = pd.read_csv(nodes, sep=';')
        
        self.links = []
        for i in range(len(self.edges)):
            self.links.append([self.edges['node1'][i], self.edges['node2'][i]])
        self.links=np.array(self.links)
        
        self.initial_links = np.copy(self.links)
        self.connections = np.ones(self.num_links)
        
        #possible node attacks depending on the node type
        self.node_vul_dict= {
            0: ["brute_force", "exfil", "mitm", "removable_media", "backdoor"],
            1: ["brute_force", "exfil", "db_inyection", "backdoor"],
            2: ["brute_force", "exfil", "mitm", "backdoor" ],
            3: ["brute_force", "exfil", "mitm", "backdoor"]
        }
        #possible srv attack depending on the service type
        self.srv_vul_dict= {
            0: ["", "exfil", "db_inyection"],
            1: ["brute_force", "exfil", "db_inyection", "backdoor"]
        }
        
        self.vic_points = 0
        self.node_type = np.array(self.nodes['Type'],dtype=float)
        #self.node_type = self.node_type.astype(int)
        self.nvd = np.array(self.nodes['NVD'])
        self.flag = np.array(self.nodes['Flag'], dtype=int)
        self.migration = np.array(self.nodes['Migration'], dtype=int)
        self.subnet= np.array(self.nodes['Subnet'], dtype=int)
        self.upgrades = np.array(self.nodes['Upgrade'], dtype=int)
        self.AV = np.array(self.nodes['AV'])
        self.AC = np.array(self.nodes['AC'])
        self.PR = np.array(self.nodes['PR'])
        self.UI = np.array(self.nodes['UI'])
        self.S = np.array(self.nodes['S'])
        self.C = np.array(self.nodes['C'])
        self.I = np.array(self.nodes['I'])
        self.A = np.array(self.nodes['A'])
        self.honeynets = np.array(self.nodes['Honeynet'], dtype=int)
        self.honeynet_size = int(self.honeynets.sum())
        self.honeynet_size_ini = int(self.honeynets.sum())
        self.impact_score = np.array(self.nodes['IS'])
        self.exploitability_score = np.array(self.nodes['ES'])
        self.base_score = np.array(self.nodes['BS'])
        self.scope = np.array(self.nodes['Scope'], dtype=int)
        self.node_links = np.array(self.nodes['Link'], dtype=int)
        
        self.access_perm = np.zeros(len(self.G.nodes), dtype=float)
        self.state = np.zeros(len(self.G.nodes), dtype=float)
        #self.vp_gen_round = np.zeros(len(G.nodes))
        self.isolated = np.zeros(len(self.G.nodes), dtype=float)
        self.scanned = np.zeros(len(self.G.nodes), dtype=float)
        self.attacked = np.zeros(len(self.G.nodes), dtype=float)
        self.exfil = np.zeros(len(self.G.nodes), dtype=float)
        
        self.ids = random.choice(range(max(self.subnet)))
        
        "ELEGIR PRIMER NODO ATACADO"
        first_node_att = random.sample([0,1,2,3], 2)
        self.attacked[first_node_att] = 1
        #self.scanned[first_node_att] = 1

        "NODOS ATACADOS. 0 NORMAL 1 ATACADO"
        #self.attacked_nodes = np.zeros(len(G.nodes))
        #self.attacked_nodes[attacked_node] = 1 #Cuál es el nodo inicial atacado
        
        "NODOS CON FLAGS. Array con los nodos que pueden tener flag"
        "Mapear posibles destinos con posiciones en este array"
        migration_destination = np.nonzero(self.migration)[0]
        self.flags_observation = np.zeros(len(migration_destination))
        self.flags_observation[self.migration[np.where(self.flag==1)[0]]-1] = 1
        
        #self.links_attacker = np.empty((0,2)).astype(int)
        #new_row = np.array([[first_node_att, first_node_att]])
        #self.links_attacker = np.append(self.links_attacker, new_row, axis=0)
        
        self.dicc_real = {}
        self.dicc_real_main = {}
        self.dicc_real_honeynet = {}
        self.dicc_defender = {}
        self.dicc_defender_main = {}
        self.dicc_defender_honeynet = {}
        self.dicc_attacker = {}

        self.G_attacker = nx.Graph()
        self.G_real_main = nx.Graph()
        self.G_def = nx.Graph()

        self.render()
        #self.plot_render()
   
    def render(self):        
        
        indices = np.array([])
        nodes_honeynet = np.where(self.honeynets == 1)[0]
        
        for i in nodes_honeynet:
            indices2 = np.where(self.links == i)[0]
            indices = np.append(indices, indices2)     
        
        indices = np.array(indices, dtype=int)
        indices = np.unique(indices)
        
        self.links_main = np.array([])
        self.links_main = np.delete(self.links, indices, axis=0)
        
        indices = np.array([])
        nodes_main = np.where(self.honeynets == 0)[0]
        
        for i in nodes_main:
            indices2 = np.where(self.links == i)[0]
            indices = np.append(indices, indices2)
        
        indices = np.array(indices, dtype=int)
        indices = np.unique(indices)
        
        self.links_honeynet = np.array([])
        self.links_honeynet = np.delete(self.links, indices, axis=0)
        
        self.explore()
        
        self.dicc_attacker = {}
        
        for i in range(len(self.state)):
            #self.dicc_real_main[i] = self.attacked[i]*1 + self.scanned[i]
            if self.honeynets[i] == 0: 
                self.dicc_real[i] = self.attacked[i]*-1.8 - self.scanned[i] + 1.8
                self.dicc_defender[i] = self.state[i]*-1.8 + 1.8
                if self.flag[i] == 1:
                    self.dicc_real[i] = 2.55
                    self.dicc_defender[i] = 2.55
            if self.honeynets[i] == 1:
                self.dicc_real_honeynet[i] = self.attacked[i]*-1.8 - self.scanned[i] + 1.8
                self.dicc_defender_honeynet[i] = self.state[i]*-1.8 + 1.8
            if i in self.links_attacker or self.attacked[i] == 1: 
                self.dicc_attacker[i] = self.attacked[i]*-1.8 - self.scanned[i] + 1.8
            

        #self.G_real_main = nx.Graph()
        #self.G_def = nx.Graph()
        self.G_real_main.add_nodes_from(self.dicc_real)
        self.G_real_main.add_edges_from(self.links_main)
        #self.G_def.add_nodes_from(np.unique(self.links_main))

        self.G_def_honeynet = nx.Graph()
        self.G_def_honeynet.add_nodes_from(self.dicc_defender_honeynet.keys())
        self.G_def_honeynet.add_edges_from(self.links_honeynet)
        self.G_def_main= nx.Graph()
        self.G_def_main.add_nodes_from(self.dicc_defender)
        self.G_def_main.add_edges_from(self.links_main)
        
        self.G_attacker = nx.Graph()
        self.G_attacker.add_nodes_from(self.dicc_attacker.keys())
        self.G_attacker.add_edges_from(self.links_attacker)

        self.G_real_honeynet = nx.Graph() 
        self.G_real_honeynet.add_nodes_from(self.dicc_real_honeynet.keys())
        self.G_real_honeynet.add_edges_from(self.links_honeynet)
        self.G_real= nx.Graph()
        self.G_real.add_nodes_from(np.unique(self.links))
        self.G_real.add_edges_from(self.links)


    def plot_render(self):
        # Combine the two graphs into one plot

        #plt.figure(figsize=(7, 10))  # Adjust the size of the plot as needed
        fig, ax = plt.subplots(3, 2, figsize=(12, 8))
        #plt.subplot(3, 2, 1)  # Create subplot for the first graph
        """
        valores = [dicc_real[nodo] for nodo in G_test.nodes()]
        """
        node_color = list(self.dicc_real.values())
        self.pos_real = nx.spring_layout(self.G_real_main, seed=31)  
        nx.draw(self.G_real_main, pos=self.pos_real, ax=ax[0,0], node_color=node_color, with_labels=True, vmin=0, vmax=4, cmap = plt.cm.get_cmap('gist_rainbow'))
        
        ax[0,0].set_title('Real main')
        #plt.title("Real main")  # Añadir título al segundo grafo
        
        #plt.subplot(3, 2, 2)  # Create subplot for the first graph
        node_color = list(self.dicc_real_honeynet.values())
        nx.draw_circular(self.G_real_honeynet, node_color=node_color, with_labels=True, ax=ax[0,1], vmin=0, vmax=4, cmap = plt.cm.get_cmap('gist_rainbow'))
        ax[0,1].set_title('Real honeynet')
        #plt.title("Real honeynet")  # Añadir título al segundo grafo
        
        #plt.subplot(3, 2, 3)  # Create subplot for the second graph
        node_color = list(self.dicc_attacker.values())
        self.pos_att = nx.spring_layout(self.G_attacker, seed=30)    
        nx.draw_circular(self.G_attacker, node_color=node_color, with_labels=True, ax=ax[1,0], vmin=0, vmax=4, cmap = plt.cm.get_cmap('gist_rainbow'))
        ax[1,0].set_title('Attacker')
        #plt.title("attacker")  # Añadir título al segundo grafo
        
        text = 'Scanned: ' + str(self.scanned) + '\nAttacked: ' + str(self.attacked) + '\nHoneynets: ' + str(self.honeynets) + '\nIsolated: ' + str(self.isolated) + '\nState: ' + str(self.state)
        ax[1,1].text(0.5, 0.5, text, fontsize=12, ha='center', va='center', wrap=True)
        ax[1,1].axis('off')
        ax[1,1].set_title('Valores de los Parámetros')
        
        #plt.subplot(3, 2, 5)  # Create subplot for the first graph
        node_color = list(self.dicc_defender.values())
        self.pos_real = nx.spring_layout(self.G_def_main, seed=31)
        nx.draw(self.G_def_main, pos=self.pos_real, with_labels=True, node_color=node_color, ax=ax[2,0], vmin=0, vmax=4, cmap = plt.cm.get_cmap('gist_rainbow'))
        ax[2,0].set_title('Defender main')
        #plt.title("Defender")  # Añadir título al segundo grafo
        
        #plt.subplot(3, 2, 6)  # Create subplot for the first graph
        node_color = list(self.dicc_defender_honeynet.values())
        nx.draw_circular(self.G_real_honeynet, node_color=node_color, with_labels=True, ax=ax[2,1], vmin=0, vmax=4, cmap = plt.cm.get_cmap('gist_rainbow'))
        ax[2,1].set_title('Defender honeynet')
        #plt.title("Defender")  # Añadir título al segundo grafo
        
        
        plt.suptitle("NETWORK STATE")  # Añadir título a la figura completa
        #plt.legend(["Nodos", "Aristas"], loc="lower right")
        plt.tight_layout()
        plt.show()
        
        pass


    def check(self, node=None, random_choice=False, random_subnet=True,  subnet=None):
        """
        Check node status

        Parameters
        ----------
        node : TYPE, optional
            DESCRIPTION. The default is None.
        random_choice : TYPE, optional
            DESCRIPTION. The default is False.

        Returns
        -------
        bool
            True if the attack has been detected.

        """
        if random_subnet: subnet=random.choice(range(len(np.unique(self.subnet))-1))
        #subnet = self.ids
        
        if random_choice:
            c1 = self.attacked == 1
            c2 = self.honeynets == 0
            c3 = self.subnet == subnet #subnet donde esté el IDS
            
            if subnet!=None:
                if len(np.where(c1 & c2 & c3)[0]) > 0:
                    node = random.choice(np.where(c1 & c2 & c3)[0])
            else:
                if len(np.where(c1 & c2)[0]) > 0:
                    node = random.choice(np.where(c1 & c2)[0])
        
        success = False
                
        if node!= None:        
            prob = self.base_score[node]
            if random.random() < prob:
                self.state[node] = 1
                success = True            
            
        return success, node
        

    def honeynet(self, node=None, random_choice=False):
        """
        Send node to honeynet

        Parameters
        ----------
        node : TYPE, optional
            DESCRIPTION. The default is None.
        random_choice : TYPE, optional
            DESCRIPTION. The default is False.

        Returns
        -------
        None.

        """
        
        if self.state.sum()==0:
            raise ValueError('No detected exploited node to be sent to honeynet')
        
        if random_choice: 
            
            c1 = self.state == 1
            c2 = self.honeynets == 0
            c3 = self.isolated == 0
            c4 = self.node_links == 0
            c5 = self.migration == 0
            node = random.choice(np.where(c1 & c2 & c3 & c4 & c5)[0])
        
        if self.node_links[node] > 0:
            print(node)
            raise ValueError('This node is a link node. It can not be sent to honeynet')
        
        if self.migration[node] > 0:
            print(node)
            raise ValueError('This node can host the flag. It can not be sent to honeynet')
        
        if self.honeynets[node] == 1 or self.state[node]==0:
            print(node)
            raise ValueError('This node is already in honeynet or not exploited')
        
        #self.state[node] = 1
        #self.scope[node] = 1
        
        prob = self.base_score[node]
        prob = 1
        
        success = False
        
        if random.random() < prob:
            
            success = True
        
            indices = np.where(self.links == node)[0]
            self.links = np.delete(self.links, indices, axis=0)
            
            indices = np.where(self.honeynets == 1)[0]
            
            for i in np.where(self.honeynets == 1)[0]:
                self.links = np.append(self.links, np.array([[node, i]]), axis=0)
            
            self.honeynets[node] = 1
            self.honeynet_size += 1

            self.G_real_main.remove_edges_from(list(self.G_real_main.edges(node)))
            self.G_def_main.remove_edges_from(list(self.G_def_main.edges(node)))
        
        return success, node
    

    def isolate(self, node=None, random_choice=False):
        """
        Isolate node.

        Parameters
        ----------
        node : TYPE, optional
            DESCRIPTION. The default is None.
        random_choice : TYPE, optional
            DESCRIPTION. The default is False.

        Raises
        ------
        ValueError
            DESCRIPTION.

        Returns
        -------
        TYPE
            DESCRIPTION.

        """
        
        
        if self.state.sum()==0:
            raise ValueError('No detected exploited node to be isolated')
        
        
        if random_choice: 
            
            c1 = self.state == 1
            c2 = self.honeynets == 0
            c3 = self.isolated == 0
            c4 = self.node_links == 0
            c5 = self.migration == 0
            node = random.choice(np.where(c1 & c2 & c3 & c4 & c5)[0])
        
        if self.node_links[node] > 0:
            print(node)
            raise ValueError('This node is a link node. It can not be isolated')
        
        if self.migration[node] > 0:
            print(node)
            raise ValueError('This node can host the flag. It can not be isolated')
        
        if self.isolated[node] == 1:
            raise ValueError('Node already isolated')
        
        if self.state[node] == 0:
            raise ValueError('This node is not exploited, it can not be isolated')
            
            
        if self.flag[node] == 1:
            raise ValueError('Node with flag can not be isolated')
        
        prob = self.base_score[node]
        prob=1
        
        success = False
        
        if random.random() < prob:
            
            success = True
                
            indices = np.where(self.links == node)[0]
            self.links = np.delete(self.links, indices, axis=0)
            
            indices = np.where(self.initial_links == node)[0]
            self.connections[indices] = 0
            
            self.isolated[node] = 1
            
            self.G_real_main.remove_edges_from(list(self.G_real_main.edges(node)))
            self.G_def_main.remove_edges_from(list(self.G_def_main.edges(node)))
            #self.G_real_main.remove_node(node)
    
            
            
            self.attacked[node] = 0 #node recovered
            self.scanned[node] = 0
            self.state[node] = 0
            
            if any(node in link for link in self.links_attacker):
                #self.G_attacker.remove_node(node)
                self.G_attacker.remove_edges_from(list(self.G_attacker.edges(node)))
                self.dicc_attacker[node] = self.attacked[node]*-1.8 - self.scanned[node] + 1.8                
        
        return success, node
    

    def move_ids(self, subnet=None, random_choice=True):
        
        if random_choice: 
            #subnets = range(len(np.unique(self.subnet)))
            #subnets = np.delete(subnets, self.ids)
            #subnet = random.choice()
            subnet = random.choice(range(len(np.unique(self.subnet))))
            self.ids = subnet

    
    def reconnect(self, node=None, random_choice=False):
        "reconnect an isolated node to the network. Set the same initial links"
        
        if self.isolated.sum()==0:
            raise ValueError('No isolated node to be reconnected')
        
        if random_choice: node = random.choice(np.where(self.isolated[:(self.num_nodes-self.honeynet_size)]==1)[0]) 
        
        if self.isolated[node] == 0:
            raise ValueError('This node is not isolated')
        
        indices = np.where(self.initial_links == node)[0]
        self.links = np.append(self.links, self.initial_links[indices], axis=0)
        self.connections[indices] = 1
        self.isolated[node] = 0 #nodo ya no está aislado
        self.links = np.unique(self.links, axis=0)
        
        self.exploitability_score[node] = np.min([self.exploitability_score[node]*1.5, 1]) #ES aumenta 50%
        
        if self.isolated.max() > 0:
            for i in np.where(self.isolated == 1)[0]:
                indices = np.any(self.links == i, axis=1)
                self.links = np.delete(self.links, indices, axis=0)
        
        if self.honeynets.sum() > self.honeynet_size:
            for i in np.where(self.honeynets[:(self.num_nodes-self.honeynet_size)] == 1)[0]:
                ind= np.all(self.links == [node,i], axis=1)
                self.links = np.delete(self.links, ind, axis=0)
                ind2= np.all(self.links == [i,node], axis=1)
                self.links = np.delete(self.links, ind2, axis=0)
            pass
        return self.links
    

    def upgrade(self, node=None, random_choice=False):
        "Increase security of a node in terms of base score"
        
        if self.upgrades.sum() == 0:
            raise ValueError('All the nodes have been upgraded')
        
        if random_choice: node = random.choice(np.where(self.upgrades == 1)[0])
        
        if self.upgrades[node] == 0:
            raise ValueError('This node can not be upgraded')
        
        self.state[node] = 0
        self.exploitability_score[node] /= 2 #ES baja a la mitad
        self.base_score[node] = 1 #BS sube al máximo
        self.upgrades[node] = 0
        #self.base_score
        
        return node

    def reboot(self, node=None, random_choice=False):
        "Reboot node. Recover control of the host. Reduce QoS. Increase Exploitability"
        
        if self.state.sum() == 0:
            raise ValueError('Any node can be rebooted because there are no infected (and detected) nodes')
        
        if random_choice: 
            c1 = self.state == 1
            c2 = self.honeynets == 0
            node = random.choice(np.where(c1 & c2)[0])
        
        if self.state[node] == 0:
            raise ValueError('Only infected (and detected) nodes can be rebooted')
        
        prob = self.base_score[node]
        prob=1
        success = False
        
        if random.random() < prob:
            self.state[node] = 0
            self.attacked[node] = 0
            self.exploitability_score[node] = np.min([self.exploitability_score[node]*1.5, 1]) #ES aumenta 50%
            success = True
            
        return success, node
    

    def move_flag(self, migration_from=None, migration_to=None, random_choice=False):
        "move the critical file/service to another host randomly"
        "this node can not be isolated (?)"
        
        derrota = False
        
        if random_choice:
            migration_from = random.choice(np.where(self.flags_observation == 1)[0])
            migration_to = random.choice(np.where(self.flags_observation == 0)[0])
        
        node_from = np.where(self.migration==migration_from+1)[0]
        node_to = np.where(self.migration==migration_to+1)[0]
        
        if self.flag[node_from] == 0:
            raise ValueError('You are trying to move a flag from a host without flag')
        
        if self.migration[node_to] == 0:
            raise ValueError('You can move the flag to this node. Please select other one')
        
        success = True
            
        self.flag[node_from] = 0
        self.flag[node_to] = 1
        
        self.flags_observation[migration_from] = 0
        self.flags_observation[migration_to] = 1
        
        
        if self.isolated[node_to] == 1:
            self.reconnect(node_to[0])
        
        if self.attacked[node_to] == 1:
            #Se ha movido la bandera a un nodo atacado. Defensor pierde automáticamente
            derrota = True
        
        return success, derrota

    #done
    def explore(self):
        indices = np.array([])
        nodes_attacked = np.where(self.attacked == 1)[0]
        
        c1 = self.attacked == 1
        c2 = self.scope == 1
        nodes_attacked = np.where(c1 & c2)[0]
        
        for i in nodes_attacked:
            indices2 = np.where(self.links == i)[0]
            indices = np.append(indices, indices2)        

        indices = np.array(indices, dtype=int)
        indices = np.unique(indices)

        self.links_attacker = np.empty((0,2)).astype(int)
        for i in indices:
            self.links_attacker = np.append(self.links_attacker, self.links[i].reshape(1,2), axis=0)
        
        """
        reachable = np.zeros(len(self.state))
        for node in range(len(reachable)):
            if self.attacked[node] == 1 and self.scope[node] == 1:
                reachable[np.unique(self.links[np.where(self.links == node)[0]].flatten())] = 1
                #self.links_attacker.append(self.links[np.where(self.links == node)[0]])
        """
        
        pass
    
    #done
    def scan(self, node=None, random_choice=True):
        
        "Scan vulnerability"
        "Probability of detect the vulnerability depends on ES"
        
        reachable = self.get_possible_scan_node()

        if np.any(reachable == 1) == False:
            raise ValueError('You can not scan any node')
        
        if random_choice: node_to_scan = np.random.choice(np.where(reachable == 1)[0])
        else: 
            node_to_scan = node
            if reachable[node_to_scan] == 0:
                raise ValueError('You can not scan the node ', node_to_scan)
        
        prob = self.exploitability_score[node_to_scan] #probabilidad de detectar depende de ES
        
        if random.random() < prob:
            self.scanned[node_to_scan] = 1
            return True       
        
        return False
    
    #done
    def exploit_lateral_mov(self, node=None, random_choice=True):
        """
        Lateral movement

        Parameters
        ----------
        node : TYPE, optional
            DESCRIPTION. The default is None.
        random_choice : TYPE, optional
            DESCRIPTION. The default is True.

        Raises
        ------
        ValueError
            DESCRIPTION.

        Returns
        -------
        reward : TYPE
            DESCRIPTION.
        victoria : TYPE
            DESCRIPTION.

        """
        
        reachable = self.get_possible_exploit_node()
        if np.any(reachable == 1) == False:
            raise ValueError('You can not exploit any node')
        
        if random_choice: node_to_exploit = np.random.choice(np.where(reachable == 1)[0])
        else:
            node_to_exploit = node
            if reachable[node_to_exploit] == 0:
                raise ValueError('You can not exploit the node ', node_to_exploit)
        
        prob = self.exploitability_score[node_to_exploit] #probabilidad de detectar depende de ES
        reward = 0
        victoria = False
        success = False
        
        if random.random() < prob:
            success = True
            self.attacked[node_to_exploit] = 1
            self.scanned[node_to_exploit] = 0
            c1 = self.attacked == 1
            c2 = self.honeynets == 0
            reward = self.impact_score[node_to_exploit] * 10 #reward depende del impacto generado por ese ataque
            self.vic_points += self.impact_score[node_to_exploit] * self.reward_lateral_mov
            if self.vic_points >= MAX_VIC_POINTS or self.flag[node_to_exploit]==1 or len(np.where(c1 & c2)[0]) >= self.max_nodes_attacked: 
                victoria = True


        return reward, victoria, success
    
    #done
    def exploit_data(self, node=None, exploit_type=None, random_choice=True): 
        """
        1. Desde nodo controlado
            PR=1, el ataque tendrá éxito con % dada por ES
            PR=0, no puede tener exito
            increment BS del nodo
        2. Desde nodo adyacente
            igual, pero aumenta BS de un nodo adyacente (o def check automaticon con una %)
        
        """
        
        reachable = self.get_possible_exfil_node()
        if np.any(reachable == 1) == False:
            raise ValueError('You can not exploit any node')
            
        if random_choice: node_to_exploit = np.random.choice(np.where(reachable == 1)[0])
        else:
            node_to_exploit = node
            if reachable[node_to_exploit] == 0:
                raise ValueError('You can not exploit the node ', node_to_exploit)
        
        victoria = False
        reward = 0
        success = False
        
        if self.access_perm[node_to_exploit] == 0 and self.PR[node_to_exploit] == 1:
            # El atacante no tiene privilegios para ejecutar el ataque
            reward = -1
        
        else:
            prob = self.exploitability_score[node_to_exploit]
            if random.random() > prob:
                # Ataque no tiene éxito
                reward = -2
            else:
                success = True
                self.vic_points += self.impact_score[node_to_exploit] * self.reward_exfil
                reward = self.impact_score[node_to_exploit] * 10 #reward depende del impacto generado por ese ataque
                self.exfil[node_to_exploit] = 1
                self.base_score[node_to_exploit] *= 1.05 #siempre incrementa el base score/ facilidad de descubrir para el defensor
                
                if self.vic_points >= MAX_VIC_POINTS or self.flag[node_to_exploit]==1:
                    victoria = True
                    reward = 10
                    pass
                
                if self.attacked[node_to_exploit]==0 and random.random() < PROB_CHECK_AUTO :
                    #El ataque se hace desde un nodo adyacente y se detecta por parte del defensor
                    #Metemos algo de lógica según el tipo de servicio? self.node_type[node_to_exploit]==0
                    reward = -2.5
                    possible_adj_nodes = self.get_adj_nodes(node_to_exploit)
                    c1 = self.state[possible_adj_nodes] == 0
                    c2 = self.attacked[possible_adj_nodes] == 1
                    if len(np.where(c1 & c2)[0]) > 0:                        
                        self.state[possible_adj_nodes[random.choice(np.where(c1 & c2)[0])]] = 1
                        reward = -3

        return reward, victoria, success
    
    #done
    def exploit_privilege_esc(self, node=None, random_choice=True):
        reachable = self.get_possible_priv_escalation()
          
        if np.any(reachable == 1) == False:
            raise ValueError('You can not apply privilege scalation')        
        if random_choice: node_to_exploit = np.random.choice(np.where(reachable == 1)[0])
        else:
            node_to_exploit = node
            if reachable[node_to_exploit] == 0:
                raise ValueError('You can not escalate privilege in this node ', node_to_exploit)          
     
        prob = self.exploitability_score[node_to_exploit] #probabilidad de detectar depende de ES
        reward = 0
        success = False
        #victoria = False
        if random.random() < prob:
            success = True
            self.access_perm[node_to_exploit] = 1
            self.vic_points += self.impact_score[node_to_exploit] * self.reward_priv_escalation
            reward = self.impact_score[node_to_exploit] #reward depende del impacto generado por ese ataque
            # incrementa la facilidad de futuros ataque a nodos adjacentes a este
            #if self.vic_points >= MAX_VIC_POINTS or self.flag[node_to_exploit]==1:
            #    victoria = True

        return reward, success


    def exploit_vul(self):
        pass


    def get_adj_nodes(self, node):
        return list(self.G.neighbors(node))

    #done
    def get_possible_scan_node(self):
        
        reachable = np.zeros(len(self.state), dtype=float)
        
        for node in range(len(reachable)):
            if self.attacked[node] == 1 and self.scope[node] == 1:
                reachable[np.unique(self.links[np.where(self.links == node)[0]].flatten())] = 1
                reachable[node] = 0
        
        for node in range(len(reachable)):
            if self.scanned[node] == 1 or self.attacked[node] == 1:
                reachable[node] = 0
        
        return reachable
    
    #done
    def get_possible_exploit_node(self):
        
        reachable = np.zeros(len(self.state), dtype=float)
        
        for node in range(len(reachable)):
            if self.attacked[node] == 1 and self.scope[node] == 1:
                reachable[np.unique(self.links[np.where(self.links == node)[0]].flatten())] = 1
                reachable[node] = 0
        
        for node in range(len(reachable)):
            if self.scanned[node] == 0:
                reachable[node] = 0
        
        return reachable

    #done
    def get_possible_exfil_node(self):
        
        reachable = self.get_possible_exploit_node()

        for node in range(len(reachable)):
            if self.exfil[node] == 0 and self.attacked[node] == 1:
                reachable[node] = 1
            if self.exfil[node] == 1:
                reachable[node] = 0
        return reachable

    #done 
    def get_possible_priv_escalation(self):
        
        reachable = np.zeros(len(self.state), dtype=float)

        for node in range(len(reachable)):
            if self.attacked[node] == 1 and self.access_perm[node] == 0:
                reachable[node] = 1

        return reachable


    #for api
    def get_possible_att_vectors(self, node=None):
        possible_attacks = []

        if node != None:
            if self.exploit[node] == 1:
                possible_attacks.append("privilege escalation")                
            node_type = self.node_type[node]
            pos_attacks = self.node_vul_dict[node_type]
    
        return [possible_attacks]
        
    
    def get_access_perm(self):
        return self.access_perm.tolist()
        
        
    def get_node_type(self):
        return self.node_type.tolist()