from aliased_sql.lookup import select_title as lookup


def prompt_for_title():
    title = input().strip()
    return lookup(title=title)
