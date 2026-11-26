from collections import defaultdict
import streamlit as st
import os
import cv2
import pytesseract
pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
print(pytesseract.pytesseract.tesseract_cmd) 
import re
from PIL import Image
from io import BytesIO

# Configuration
UPLOAD_FOLDER = './static/uploads/'
REDACTED_FOLDER = './static/redacted/'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REDACTED_FOLDER, exist_ok=True)

# Load Haar Cascade for face detection
face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")

# Regex patterns to detect sensitive information
SENSITIVE_PATTERNS = [
    r"\b\d{10}\b",                  # Phone numbers (10 digits)
    r"\b[A-Z]{5}\d{4}[A-Z]{1}\b",  # PAN card numbers
    r"\b\d{2}/\d{2}/\d{4}\b",      # Dates (dd/mm/yyyy)
    r"\b[A-Z][a-zA-Z]+\s[A-Z][a-zA-Z]+\b", # Full names (simple pattern)
    r"\b\d{4}\s\d{4}\s\d{4}\b",  # Credit card numbers
    r"\b\d{1,3}\b",                # Ages (1 to 3 digits)
    r"Father'?s\sName[:\s]+[A-Za-z\s]+", # Father's Name
    r"S/o\s[A-Za-z\s]+"            # Father's Name (alternative)
]

# Function to redact sensitive content
def redact_sensitive_content(image_path, output_path, face_radius):
    redaction_level = 50  # Set redaction level to 50%

    image = cv2.imread(image_path)
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    # Calculate blur radius based on redaction level (scaled from 0-100 to a reasonable blur size)
    blur_radius = max(1, (redaction_level * 50) // 10 + 1)  # Scale blur with redaction level
    blur_radius = blur_radius if blur_radius % 2 == 1 else blur_radius + 1

    face_blur_radius = max(1, (face_radius * 20) // 10 + 1)  # Scale face blur with face_radius
    face_blur_radius = face_blur_radius if face_blur_radius % 2 == 1 else face_blur_radius + 1

    # Detect faces
    faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(30, 30))
    for (x, y, w, h) in faces:
        extended_y_start = max(0, y - int(h * 0.5))  # Extend upward to include hair
        extended_y_end = min(image.shape[0], y + int(h * 1.5))  # Extend downward to include shoulders
        extended_x_start = max(0, x - int(w * 0.2))  # Slightly extend width
        extended_x_end = min(image.shape[1], x + int(w * 1.2))

        face_region = image[extended_y_start:extended_y_end, extended_x_start:extended_x_end]
        face_region = cv2.GaussianBlur(face_region, (face_blur_radius, face_blur_radius), 0)
        image[extended_y_start:extended_y_end, extended_x_start:extended_x_end] = face_region

    # Detect text using OCR
    data = pytesseract.image_to_data(
        gray,
        output_type=pytesseract.Output.DICT,
        config="--psm 6"
    )

    # Group individual OCR words into complete lines
    lines = defaultdict(list)

    for i in range(len(data['text'])):
        word = data['text'][i].strip()

        if word and int(data['conf'][i]) > 0:
            key = (
                data['block_num'][i],
                data['par_num'][i],
                data['line_num'][i]
            )

            lines[key].append({
                'text': word,
                'left': data['left'][i],
                'top': data['top'][i],
                'width': data['width'][i],
                'height': data['height'][i]
            })

    # Convert OCR lines into text and bounding boxes
    ocr_lines = []

    for key, words in lines.items():
        words.sort(key=lambda item: item['left'])

        line_text = " ".join(item['text'] for item in words)

        x1 = min(item['left'] for item in words)
        y1 = min(item['top'] for item in words)
        x2 = max(item['left'] + item['width'] for item in words)
        y2 = max(item['top'] + item['height'] for item in words)

        ocr_lines.append({
            'text': line_text,
            'box': (x1, y1, x2, y2)
        })

    # Sort lines from top to bottom
    ocr_lines.sort(key=lambda item: item['box'][1])

    # Identify sensitive information
    redact_indices = set()

    for i, line in enumerate(ocr_lines):

        text = line['text']
        upper_text = text.upper()

        # PAN number: ABCDE1234F
        if re.search(r'\b[A-Z]{5}[0-9]{4}[A-Z]\b', upper_text):
            redact_indices.add(i)

        # Aadhaar number: 12 digits
        digits = re.sub(r'\D', '', text)

        if len(digits) == 12:
            redact_indices.add(i)

        # Phone number: 10 digits
        if len(digits) == 10:
            redact_indices.add(i)

        # Credit card number: 13 to 19 digits
        if 13 <= len(digits) <= 19:
            redact_indices.add(i)

        # Name and Father's name labels
        if re.search(r'\b(?:father.?s?\s*name|name)\b', text, re.IGNORECASE):
            redact_indices.add(i)

            # If the name appears on the next OCR line,
            # redact that line too.
            if i + 1 < len(ocr_lines):
                next_text = ocr_lines[i + 1]['text']

                if not re.search(
                    r'\b(?:date|dob|signature|income|permanent)\b',
                    next_text,
                    re.IGNORECASE
                ):
                    redact_indices.add(i + 1)

    # Blur detected sensitive lines
    for i in redact_indices:

        x1, y1, x2, y2 = ocr_lines[i]['box']

        # Add a small margin around the text
        x1 = max(0, x1 - 5)
        y1 = max(0, y1 - 5)
        x2 = min(image.shape[1], x2 + 5)
        y2 = min(image.shape[0], y2 + 5)

        sensitive_region = image[y1:y2, x1:x2]

        if sensitive_region.size > 0:
            blurred_region = cv2.GaussianBlur(
                sensitive_region,
                (blur_radius, blur_radius),
                0
            )

            image[y1:y2, x1:x2] = blurred_region


    cv2.imwrite(output_path, image)

# Streamlit App
def main():
    st.title("Image Redaction Application")
    st.write("Upload an image to redact sensitive content!!")

    # User input for face blur radius
    face_radius = st.slider("Select level of redaction for face (0-100%)", 0, 100, 50)

    uploaded_file = st.file_uploader("Choose an image file", type=["jpg", "jpeg", "png"])

    if uploaded_file is not None:
        # Save uploaded file
        filename = uploaded_file.name.replace(" ", "_")  # Replace spaces with underscores
        upload_path = os.path.join(UPLOAD_FOLDER, filename)
        redacted_path = os.path.join(REDACTED_FOLDER, f"redacted_{filename}")

        with open(upload_path, "wb") as f:
            f.write(uploaded_file.getbuffer())

        # Perform redaction
        redact_sensitive_content(upload_path, redacted_path, face_radius)

        # Display original and redacted images
        st.image(Image.open(upload_path), caption="Original Image", use_column_width=True)
        st.image(Image.open(redacted_path), caption="Redacted Image", use_column_width=True)

        # Download redacted image
        with open(redacted_path, "rb") as file:
            btn = st.download_button(
                label="Download Redacted Image",
                data=file,
                file_name=f"redacted_{filename}",
                mime="image/png"
            )

if __name__ == "__main__":
    main()
