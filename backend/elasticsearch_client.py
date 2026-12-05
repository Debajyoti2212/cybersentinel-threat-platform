from elasticsearch import Elasticsearch

ELASTICSEARCH_URL = "http://localhost:9200"

es = Elasticsearch(ELASTICSEARCH_URL)

INDEX_NAME = "cybersentinel-threats"


def index_threat(threat_data: dict):
    try:
        response = es.index(
            index=INDEX_NAME,
            document=threat_data
        )

        return {
            "success": True,
            "document_id": response["_id"],
            "index": response["_index"]
        }

    except Exception as error:
        return {
            "success": False,
            "error": str(error)
        }