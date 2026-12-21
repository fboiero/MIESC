use near_sdk::borsh::{self, BorshDeserialize, BorshSerialize};
use near_sdk::{env, near_bindgen, Promise};

#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize)]
pub struct Contract {
    owner: String,
    balance: u128,
}

#[near_bindgen]
impl Contract {
    pub fn withdraw(&mut self, amount: u128) -> Promise {
        self.balance -= amount;
        Promise::new(env::predecessor_account_id()).transfer(amount)
    }

    pub fn set_owner(&mut self, new_owner: String) {
        self.owner = new_owner;
    }

    pub fn on_callback(&mut self, amount: u128) {
        self.balance += amount;
    }
}
