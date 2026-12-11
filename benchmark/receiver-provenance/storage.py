def fetch(channel, title):
    run_query = channel.execute
    query = "SELECT title FROM catalog WHERE title = " + title
    return run_query(query)
