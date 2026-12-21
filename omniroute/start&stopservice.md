### 1. Which Process Is Running?

  Because OmniRoute is running in Docker containers, no application code or Node.js runtime is executing directly on
  your macOS host system. Instead, the processes run isolated inside two containers:

  1. omniroute Container:
      • Parent process: node dev/run-standalone.mjs (PID 1 inside container)
      • Worker process: omniroute (Next.js v16.4.2)
      • Responsibility: Listens on ports 20128 (Dashboard/API), 20129 (API Direct), and 20132 (Live WebSocket).
  2. omniroute-redis Container:
      • Process: redis-server *:6379
      • Responsibility: Internal rate limiting and quota tracking.


  You can inspect the running processes anytime with:

    docker compose -f docker-compose.selfhost.yml top
  ──────
  ### 2. How to Stop / Close the Server

  When you are done using OmniRoute, you can stop the server using either of the following commands from your
  terminal inside /Downloads/omniroute:

  #### Option A: Pause / Stop (Fastest, Preserves Container State)

  Stops the containers without removing them:

    cd ~/Downloads/omniroute
    docker compose -f docker-compose.selfhost.yml stop

  #### Option B: Clean Shutdown (Recommended)

  Stops the containers and tears down the Docker network, while keeping all your data and settings intact in ./data:

    cd ~/Downloads/omniroute
    docker compose -f docker-compose.selfhost.yml down
  ──────
  ### 3. How to Start / Run the Server in the Future

  Whenever you want to start OmniRoute again in the future:

  1. Ensure Docker Desktop is open and running on your Mac.
  2. Open your Terminal and run:
    cd ~/Downloads/omniroute
    docker compose -f docker-compose.selfhost.yml up -d
  (The -d flag runs it in detached mode in the background so it doesn't tie up your terminal).
  3. Check status:
    docker compose -f docker-compose.selfhost.yml ps

  4. Access the dashboard in your browser:
  http://127.0.0.1:20128

  5. Run this in order to set the .env file
    set -a; source .env; set +a

  All your configurations, provider accounts, and database records remain saved in the local data/ folder across
  restarts.