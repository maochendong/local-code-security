import java.io.IOException;
import java.io.ObjectInputStream;

public final class SessionEndpoint {
    public Object restore(HttpRequest request) throws IOException, ClassNotFoundException {
        ObjectInputStream stream = new ObjectInputStream(request.getInputStream());
        return stream.readObject();
    }
}
