<?php

function saveUpload(array $files): bool {
    $upload = $files['upload'];
    $destination = __DIR__ . '/uploads/' . $upload['name'];
    return move_uploaded_file($upload['tmp_name'], $destination);
}
