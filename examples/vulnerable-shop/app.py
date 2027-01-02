"""A small shop that lets everybody in. Every flaw here is on purpose: do not run it on a network."""

import hashlib
import sqlite3

import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, render_template_string, request

app = Flask(__name__)
archive_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@app.get("/")
def hello():
    name = request.args.get("name", "stranger")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.get("/orders")
def orders():
    db = sqlite3.connect("shop.db")
    return {"orders": db.execute("SELECT * FROM orders WHERE customer = '" + request.args["customer"] + "'").fetchall()}


@app.post("/register")
def register():
    password = request.form["password"]
    return {"stored": hashlib.md5(password.encode()).hexdigest()}


@app.get("/rates")
def rates():
    return requests.get("https://rates.example.com/today", verify=False).json()
