use crate as infrastructure;

use alicerce::errors;
use {{crate_name}}_application as application;
use {{crate_name}}_config as config;
use {{crate_name}}_database as database;
use {{crate_name}}_domain as domain;

pub mod auth;
pub mod cache;
pub mod entities;
pub mod realtime;
pub mod repositories;

pub mod crypto;

pub mod mail;
pub mod outbox;

pub mod key_rotation;
