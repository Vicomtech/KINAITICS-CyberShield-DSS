import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt
import numpy as np
import random
import time
import sys
import csv

class Utils():

    def create_shuffled_network_topology(self, num_nodes=20):
        initial_groups = [
            [0, 1, 2, 3],    
            [4, 5, 6, 7],    
            [8, 9, 10, 11],  
            [12, 13, 14, 15],
            [16, 17, 18, 19] 
        ]       
        original_connections = [
            (0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3),
            (4, 5), (4, 6), (4, 7), (5, 6), (5, 7), (6, 7),
            (8, 9), (8, 10), (8, 11), (9, 10), (9, 11), (10, 11),
            (12, 13), (12, 14), (12, 15), (13, 14), (13, 15), (14, 15),
            (12, 0), (12, 1), (12, 2), (12, 3),
            (13, 4), (13, 5), (13, 6), (13, 7),
            (14, 8), (14, 9), (14, 10), (14, 11),
            (16, 17), (16, 18), (16, 19), (17, 18), (17, 19), (18, 19)
        ]
        shuffled_nodes = list(range(num_nodes))
        random.shuffle(shuffled_nodes)
        node_mapping = {original: shuffled for original, shuffled in zip(range(num_nodes), shuffled_nodes)}
        shuffled_connections = [(node_mapping[a], node_mapping[b]) for (a, b) in original_connections]
        shuffled_groups = [[node_mapping[node] for node in group] for group in initial_groups]
        print("Shuffled groups:")
        
        for i, group in enumerate(shuffled_groups, start=1):
            print(f"Group {i}: {group}")
            
        with open('shuffled_edges.csv', 'w', newline='') as csvfile:
            writer = csv.writer(csvfile, delimiter=';')
            writer.writerow(['node1', 'node2'])
            for connection in shuffled_connections:
                writer.writerow(connection)
            print("Shuffled connections have been written to 'shuffled_edges.csv'.")

        return shuffled_groups


    def init_network_config(self):
        subnets = self.create_shuffled_network_topology()

        with open('nodes2.csv', mode='r') as file:
            csv_reader = csv.reader(file)
            dataset = list(csv_reader)

        dataset = self.write_network_config(subnets, dataset)

        """
        for idx, subnet in enumerate(subnets):
            for node in subnet:
                dataset[node][col_subnet] = idx+1
                dataset[node][col_scope] = scope[node]
                dataset[node][col_pr] = 
        """
        with open('nodes2.csv', mode='w', newline='') as file:
            csv_writer = csv.writer(file)
            csv_writer.writerows(dataset)


    def write_network_config(self, subnets, dataset):
        """
        Possible attacks:
        1. Lateral movement (PR, bruteforce): >1 type
        2. Data exfil (exfil, sql_inyect): >1
        3. Priv. escalation: 1 
        4. Others (backdoor)

        Node stats:
        -scope: enables bruteforce
        -PR: enables lateral data exfil 

        srv: PR=1 & scope=1
        work: PR=0-1 & scope=0-1
        """

        srv_nodes = np.random.randint(4, 12, size=4)
        srv_flags = np.array([np.random.randint(0, high, size=2) for high in srv_nodes])
        #srv_flags = np.random.randint(srv_nodes, size=2)
        
        for i, node in enumerate(srv_nodes):
            dataset[node][1] = 1
            dataset[node][4] = i+1
        for flag in srv_flags:
            dataset[flag][3] = 1
        j=1
        for i, subnet in enumerate(subnets):    
            for node in subnet:
                dataset[node][5] = i+1
                if subnet == 2:
                    dataset[node][6] = j
                    j+=1
                elif subnet == 4:
                    dataset[node][20] =1
        
        return dataset


    def init_node_subnet_dist(self, num_subnet=3, num_hosts_net=20, num_hosts_honey=4):

        subnets = [[] for _ in range(num_subnet)]
        subnet_size = ceil(num_hosts_net / num_subnet)
        links = []
        pick_range = ceil(num_hosts_net / (num_subnet-1))
        for i in range(num_subnet-1):
            low = pick_range * i
            high = pick_range * (i+1) -1
            links.append(random.randint(low, high))
        if links[-1] >= num_hosts_net: 
            links[-1] = num_hosts_net-1

        print("enlaces:",links)

        host_restantes = list(set(range(0, num_hosts_net)) - set(links))

        # Asignar los host de enlace a los grupos correspondientes
        for i, link in enumerate(links):
            subnets[i].append(link)
            subnets[i+1].append(link)
            self.link_hosts[link].link = i+1

        subnet_size_util = subnet_size
        if num_hosts_net % subnet_size == 0: 
            subnet_size_util += 1
        subnet_idx = 0
        for host in host_restantes:
            if len(subnets[subnet_idx]) < subnet_size_util:
                subnets[subnet_idx].append(host)
            else:
                if subnet_idx < num_subnet-1:
                    subnet_idx += 1
                else:
                    if host > num_hosts_net / 2:
                        subnet_idx = num_subnet - 1
                    else:
                        subnet_idx = 0
                subnets[subnet_idx].append(host)

        return subnets, links


    def init_node_scope(self, subnets, links, size_mec=20, num_hosts_net=16, mode_scope="normal"):

        """
        Función para obtener el valor al azar del 'scope' de cada host (changed o unchanged)
        Captures whether a vulnerability in one component impacts resources in components beyond its security scope
        La salida es un array del tamaño de num_hosts con dos posibles valores: 0:unchanged o 1:changed
        
        mode_scope puede ser: 
            normal: >=40% & <=55% serán changed
            changed: >=55% & <=70% serán changed
            unchanged: >=25% $ <=40% serán changed
        """

        scope = np.zeros(num_hosts_net)
        honeynet = [i for i in range(num_hosts_net, size_mec)]
        subnets.append(honeynet)

        for idx, subnet in enumerate(subnets):
            sn_links = []
            for i, host in enumerate(subnet):
                if host in links:
                    sn_links.append(i)
                    #links.remove(host)
                    scope[host] = np.int8(1)
 
            subnet_size = len(subnet) - len(sn_links)
            scope_subnet = np.zeros(subnet_size)
 
            if mode_scope == "normal":
                min_changed = ceil(0.4 * subnet_size)
                max_changed = floor(0.55 * subnet_size)
                
            elif mode_scope == "changed":
                min_changed = ceil(0.55 * subnet_size)
                max_changed = floor(0.7 * subnet_size)
                
            elif mode_scope == "unchanged":
                min_changed = ceil(0.25 * subnet_size)
                max_changed = floor(0.4 * subnet_size)

            if random.random() < 0.5:  # Al azar se escoge el número de hosts que tendrán scope changed
                changed = min_changed
            else:
                changed = max_changed


            subnet_indices = np.arange(0, subnet_size)
            random.shuffle(subnet_indices)
            for i in range(changed):
                scope_subnet[int(subnet_indices[i])] = np.int8(1)

            j = 0
            for i, host in enumerate(subnet):
                if host in links:
                    scope[host] = scope_subnet[j]
                    j += 1

            #scope = np.concatenate((scope, scope_subnet))

        print("scope mode:", mode_scope)
        for i, scope in enumerate(scope):
            print("host",i,"scope:",host)

        return scope
        

def main():
    obj = Utils()
    obj.init_network_config()

if __name__ == "__main__":
    main()