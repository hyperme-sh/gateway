import os

import uvicorn
from hypermesh_gateway_service.wireguard_websocket import MAX_DATAGRAM


def main() -> None:
    from controlplane_api.metrics import start_metrics_server

    start_metrics_server()
    from hypermesh_gateway_service.app import app

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host=host, port=port, ws="websockets-sansio", ws_max_size=MAX_DATAGRAM, ws_per_message_deflate=False)


if __name__ == "__main__":
    main()
