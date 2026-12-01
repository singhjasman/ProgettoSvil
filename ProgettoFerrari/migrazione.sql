-- =====================================================
-- MIGRAZIONE: messaggi, disattivazione account, admin
-- Esegui questo script UNA volta (phpMyAdmin > SQL)
-- =====================================================

-- 1) Permette di disattivare/riattivare un account
ALTER TABLE users
    ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1;

-- 2) Tabella dei messaggi tra utenti (legati a un annuncio)
CREATE TABLE messages (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    sender_id    INT NOT NULL,
    recipient_id INT NOT NULL,
    product_id   INT NOT NULL,
    body         TEXT NOT NULL,
    is_read      TINYINT(1) NOT NULL DEFAULT 0,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_messages_recipient (recipient_id, is_read),
    INDEX idx_messages_conversation (product_id, sender_id, recipient_id),
    CONSTRAINT fk_messages_sender
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_messages_recipient
        FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_messages_product
        FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 3) Rendi admin il tuo account (sostituisci l'email!)
UPDATE users SET role = 'admin' WHERE email = 'la-tua-email@esempio.it';
