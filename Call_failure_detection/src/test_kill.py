import mysql.connector

# Your DB credentials
db_config = {
    "database": {
        "host": "127.0.0.1",
        "port": 3306,
        "user": "root",
        "password": "Veltris@123456789",
        "database": "cfd_veltris_ai"
    }
}

def main():
    conn = None
    cursor = None
    try:
        # Connect to the database
        conn = mysql.connector.connect(
            host=db_config["database"]["host"],
            port=int(db_config["database"]["port"]),
            user=db_config["database"]["user"],
            password=db_config["database"]["password"],
            database=db_config["database"]["database"]
        )
        cursor = conn.cursor(dictionary=True)

        # Retrieve all sleep connections
        cursor.execute("SHOW PROCESSLIST;")
        processes = cursor.fetchall()

        sleep_connections = [p for p in processes if p['Command'].lower() == 'sleep']
        print(f"Found {len(sleep_connections)} sleep connections:")

        for proc in sleep_connections:
            print(f"ID: {proc['Id']}, User: {proc['User']}, Time: {proc['Time']} seconds")

        # Delete (kill) all sleep connections
        for proc in sleep_connections:
            kill_query = f"KILL {proc['Id']};"
            cursor.execute(kill_query)
            print(f"Killed connection ID {proc['Id']}")

        conn.commit()

    except mysql.connector.Error as err:
        print(f"Error: {err}")
    finally:
        if cursor is not None:
            cursor.close()
        if conn is not None:
            conn.close()

if __name__ == "__main__":
    main()
