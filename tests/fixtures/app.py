import subprocess, yaml

def load_user(raw, user_token):
    print("debug", user_token)
    data = yaml.load(raw)
    subprocess.run("echo " + str(data), shell=True)
