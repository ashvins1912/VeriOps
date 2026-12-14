"""Cross-layer comparisons for explicitly correlated flat contracts."""
def comparable(provider,consumer):
    return provider["type"]==consumer["type"] or (provider["type"]=="integer" and consumer["type"]=="number")

def compare_request(ui,api,emit):
    for field,expected in sorted(api.items()):
        actual=ui.get(field)
        if actual is None:
            if expected["required"]:emit("UI_API_REQUIRED","HIGH","Required API request field absent from declared UI payload.",[expected],field)
            continue
        if not comparable(actual,expected):
            emit("UI_API_TYPE","HIGH","Declared request field types differ; review serialization and validation.",[actual,expected],field)
        if expected["required"] and not actual["required"]:
            emit("UI_API_OPTIONAL","HIGH","UI permits omission of a required API field.",[actual,expected],field)
        if actual["nullable"] and not expected["nullable"]:
            emit("UI_API_NULLABLE","HIGH","UI permits null for a non-null API field.",[actual,expected],field)
    for field,actual in sorted(ui.items()):
        if field not in api:emit("UI_API_EXTRA","MEDIUM","UI payload declares a field absent from the API request model.",[actual],field)

def compare_response(api,ui,emit):
    for field,expected in sorted(ui.items()):
        actual=api.get(field)
        if actual is None:
            emit("API_UI_FIELD","HIGH" if expected["required"] else "MEDIUM","UI response field absent from the declared API response model.",[expected],field)
            continue
        if not comparable(actual,expected):emit("API_UI_TYPE","HIGH","Declared response field types differ.",[actual,expected],field)
        if expected["required"] and not actual["required"]:emit("API_UI_OPTIONAL","HIGH","API does not guarantee a field required by the UI.",[actual,expected],field)
        if actual["nullable"] and not expected["nullable"]:emit("API_UI_NULLABLE","HIGH","API permits null where UI declaration does not.",[actual,expected],field)

def compare_database(api,db,mapping,emit):
    for field,column in sorted(mapping.items()):
        actual=api[field];target=db[column]
        if actual["required"] and not actual["nullable"] and target["nullable"]:
            emit("API_DB_NULLABLE","HIGH","Required non-null request field maps to a nullable column in the selected CREATE TABLE declaration.",[actual,target],field)
        if actual["type"]=="decimal" and target["type"]=="number":
            emit("API_DB_PRECISION","HIGH","Decimal request field maps to an approximate numeric SQL column.",[actual,target],field)
        elif not comparable(actual,target):
            emit("API_DB_TYPE","MEDIUM","Declared API and SQL types differ; review conversion.",[actual,target],field)

def compare_event(producer,consumer,emit):
    for field,expected in sorted(consumer.items()):
        actual=producer.get(field)
        if actual is None:
            if expected["required"]:emit("EVENT_REQUIRED","HIGH","Consumer requires a field absent from the producer schema.",[expected],field)
            continue
        if not comparable(actual,expected):emit("EVENT_TYPE","HIGH","Declared producer and consumer field types differ.",[actual,expected],field)
        if expected["required"] and not actual["required"]:emit("EVENT_OPTIONAL","HIGH","Producer does not guarantee consumer-required field.",[actual,expected],field)
        if actual["nullable"] and not expected["nullable"]:emit("EVENT_NULLABLE","HIGH","Producer permits null for a non-null consumer field.",[actual,expected],field)
