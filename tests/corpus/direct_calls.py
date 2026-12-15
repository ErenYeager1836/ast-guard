import os
import pickle
import subprocess
import tempfile


def direct(cmd, data, user_id, cursor):
    os.system(cmd)  # expect: AG-102
    subprocess.Popen(cmd, shell=True)  # expect: AG-102
    pickle.loads(data)  # expect: AG-103
    tempfile.mktemp()  # expect: AG-106
    eval(data)  # expect: AG-105
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # expect: AG-101
    query = "DELETE FROM users WHERE id = " + user_id
    cursor.execute(query)  # expect: AG-101
    os.system(cmd)  # nosec
    os.system(cmd)  # nosec: AG-102
    os.system(cmd)  # ast-guard: ignore[AG-102]
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
