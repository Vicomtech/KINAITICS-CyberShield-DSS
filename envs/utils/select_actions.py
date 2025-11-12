# -*- coding: utf-8 -*-
"""
Created on Tue Oct  1 10:03:11 2024

@author: alvar
"""

import numpy as np

def split_action_idx(best_action_idx, n_actions_per_step):
    """
    Convierte un índice de acción combinada en una lista de acciones individuales.
    
    Parameters:
    - best_action_idx: Índice entero de la mejor acción en el espacio de acciones combinadas.
    - n_actions_per_step: Lista que contiene el número de acciones posibles para cada tipo de acción.
    
    Returns:
    - Lista de acciones individuales para cada tipo de acción.
    """
    actions = []
    for n_actions in reversed(n_actions_per_step):
        action = best_action_idx % n_actions  # Obtener la acción individual para esta dimensión
        actions.append(action)
        best_action_idx //= n_actions  # Reducir el índice combinado para la siguiente dimensión
    actions.reverse()  # Revertir la lista porque fue llenada en orden inverso
    actions = np.array(actions)
    return np.array(actions)
    #return actions * (1-MIN_FILTER) / (POSIBILIDADES_ROUTER - 1) + MIN_FILTER