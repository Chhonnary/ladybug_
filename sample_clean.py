# sample_clean.py — a perfectly safe Python script

def greet(name):
    message = f"Hello, {name}! Welcome to the program."
    print(message)

def add(a, b):
    return a + b

def calculate_average(numbers):
    if not numbers:
        return 0
    return sum(numbers) / len(numbers)

if __name__ == "__main__":
    greet("World")
    result = add(3, 7)
    print(f"3 + 7 = {result}")
    
    scores = [85, 90, 78, 92, 88]
    avg = calculate_average(scores)
    print(f"Average score: {avg}")
