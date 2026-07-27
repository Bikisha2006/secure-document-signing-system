from minio import Minio
from minio.error import S3Error

client = Minio(
    "minio:9000",
    access_key="minioadmin",
    secret_key="minioadmin",
    secure=False
)

BUCKET_NAME = "documents"

def create_bucket():
    try:
        if not client.bucket_exists(BUCKET_NAME):
            client.make_bucket(BUCKET_NAME)
            print("Bucket created.")
    except S3Error as e:
        print(e)

from minio.error import S3Error

def upload_file(local_path, object_name):
    try:
        client.fput_object(
            BUCKET_NAME,
            object_name,
            local_path
        )
        return True
    except S3Error as e:
        print(e)
        return False

def download_file(object_name, local_path):
    client.fget_object(
        BUCKET_NAME,
        object_name,
        local_path
    )

def delete_file(object_name):
    client.remove_object(BUCKET_NAME, object_name)