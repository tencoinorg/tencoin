"""
Block reward halving management
"""

from typing import List, Dict, Any
from ..utils.constants import INITIAL_BLOCK_REWARD, HALVING_INTERVAL


class HalvingManager:
    """Manages block reward halving schedule"""
    
    def __init__(self):
        self.halvings: List[Dict[str, Any]] = []
        self._init_halving_schedule()
    
    def _init_halving_schedule(self):
        """Initialize the halving schedule"""
        height = 0
        reward = INITIAL_BLOCK_REWARD
        
        while reward > 0:
            self.halvings.append({
                'start_height': height,
                'end_height': height + HALVING_INTERVAL - 1,
                'reward': reward
            })
            height += HALVING_INTERVAL
            reward //= 2
    
    def get_block_reward(self, height: int) -> int:
        """Get block reward for a given height"""
        for halving in self.halvings:
            if halving['start_height'] <= height <= halving['end_height']:
                return halving['reward']
        return 0
    
    def get_total_supply_at_height(self, height: int) -> int:
        """Calculate total supply up to given height"""
        total = 0
        for halving in self.halvings:
            if halving['start_height'] > height:
                break
            end = min(halving['end_height'], height)
            blocks_in_era = end - halving['start_height'] + 1
            total += blocks_in_era * halving['reward']
        return total
    
    def get_current_era(self, height: int) -> Dict[str, Any]:
        """Get current halving era information"""
        for i, halving in enumerate(self.halvings):
            if halving['start_height'] <= height <= halving['end_height']:
                return {
                    'era': i,
                    'start_height': halving['start_height'],
                    'end_height': halving['end_height'],
                    'reward': halving['reward'],
                    'blocks_remaining': halving['end_height'] - height,
                    'next_halving_height': halving['end_height'] + 1 if i + 1 < len(self.halvings) else None
                }
        return {}
    
    def get_halving_count(self, height: int) -> int:
        """Get number of halvings that have occurred up to height"""
        count = 0
        for halving in self.halvings:
            if height >= halving['end_height']:
                count += 1
            else:
                break
        return count